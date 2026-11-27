"""Gemini 4 Interactions API client (`google-genai >= 3.5.0`) and step/stream normalizers."""
from __future__ import annotations

import copy
import json
import math
import time
import uuid
from dataclasses import is_dataclass
from typing import Any

from stratum.budget import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_GLOBAL_CAP_USD,
    DEFAULT_MAX_CONCURRENT_RUNS,
    DEFAULT_MODEL,
    DEFAULT_RUN_MAX_USD,
    DEFAULT_THINKING_LEVEL,
    MODEL_PRICING_PER_1M,
    BudgetExceededError,
    BudgetLedger,
    BudgetedBackend,
    EventCallback,
    InteractionsBackend,
    LLMCallResponse,
    TokenUsage,
    _LOCAL_ZERO_COST_PROVIDERS,
    _backend_accepts_on_event,
    _lookup_model_pricing,
    calculate_cost_usd,
    call_backend_interaction,
    emit_event,
)
from stratum.media import strip_media_metadata_for_gemini
from stratum.provider_retry import call_with_retry
from stratum.transcript_repair import sanitize_transcript_for_call


DEFAULT_HIGH_THINKING_MAX_OUTPUT_TOKENS = 262144


def _normalize_gemini_status(raw_status: Any, finish_reason: Any = None) -> str:
    fr = str(finish_reason or "").strip().lower()
    st = str(raw_status or "").strip().lower()
    if fr in ("max_tokens", "length") or st in ("max_tokens", "incomplete", "requires_continuation"):
        return "max_tokens"
    if fr in ("safety", "recitation", "prohibited_content", "blocklist"):
        return fr
    return st or "completed"


def _add_token_usage(acc: TokenUsage, hop: TokenUsage) -> None:
    acc.total_input_tokens += hop.total_input_tokens
    acc.total_cached_tokens += hop.total_cached_tokens
    acc.total_output_tokens += hop.total_output_tokens
    acc.total_thought_tokens += hop.total_thought_tokens
    acc.total_tokens += hop.total_tokens
    acc.cache_creation_tokens += hop.cache_creation_tokens


def _prepare_gemini_wire_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Echo only opaque thought signatures on outbound Gemini wire input without mutating stored steps."""
    out: list[dict[str, Any]] = []
    for st in steps:
        if isinstance(st, dict) and st.get("type") == "thought" and st.get("signature"):
            out.append({"type": "thought", "signature": st["signature"]})
        else:
            out.append(st)
    return out

def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator (~4 chars/token, conservative ceiling)."""
    if not text:
        return 0
    return math.ceil(len(text) / 4)


def _normalize_content_list(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [{"type": "text", "text": raw}]
    if isinstance(raw, (bytes, bytearray)):
        return [{"type": "text", "text": raw.decode("utf-8", errors="replace")}]
    if isinstance(raw, dict):
        if "content" in raw and isinstance(raw["content"], (list, tuple)):
            return _normalize_content_list(raw["content"])
        if raw.get("type") == "text" or ("type" not in raw and "text" in raw):
            return [{"type": "text", "text": extract_text_from_content(raw.get("text"), separator="")}]
        if "type" in raw:
            return [copy.deepcopy(raw)]
        return [{"type": "text", "text": json.dumps(raw)}]
    if isinstance(raw, (list, tuple)):
        out: list[dict[str, Any]] = []
        for item in raw:
            out.extend(_normalize_content_list(item))
        return out
    if hasattr(raw, "model_dump") and callable(raw.model_dump):
        return _normalize_content_list(raw.model_dump(exclude_none=True))
    txt = extract_text_from_content(raw, separator="")
    return [{"type": "text", "text": txt}] if txt else []


def normalize_step(step: Any) -> dict[str, Any]:
    """Normalize an Interactions API step object or dict while preserving thought signatures."""
    if isinstance(step, dict):
        d = copy.deepcopy(step)
    elif hasattr(step, "model_dump"):
        d = step.model_dump(exclude_none=True)
    else:
        d = {"type": getattr(step, "type", "unknown")}
        for attr in ("content", "signature", "summary", "id", "name", "arguments", "call_id", "result", "is_error"):
            val = getattr(step, attr, None)
            if val is not None:
                d[attr] = val

    stype = d.get("type")
    if stype == "thought":
        out: dict[str, Any] = {"type": "thought"}
        if d.get("signature") is not None:
            out["signature"] = d["signature"]
        if d.get("summary") is not None:
            out["summary"] = _normalize_content_list(d["summary"])
        return out
    if stype == "function_call":
        return {
            "type": "function_call",
            "id": str(d["id"]),
            "name": str(d["name"]),
            "arguments": dict(d.get("arguments") or {}),
        }
    if stype == "function_result":
        res: dict[str, Any] = {
            "type": "function_result",
            "call_id": str(d["call_id"]),
            "name": str(d.get("name") or ""),
            "result": _normalize_content_list(d.get("result")),
        }
        if d.get("is_error"):
            res["is_error"] = True
        return res
    if stype in ("model_output", "user_input"):
        return {
            "type": stype,
            "content": _normalize_content_list(d.get("content")),
        }
    return d


def make_user_step(text: str, media_blocks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    content: list[dict[str, Any]] = [{"type": "text", "text": text}]
    if media_blocks:
        content.extend(copy.deepcopy(b) for b in media_blocks if isinstance(b, dict))
    return {"type": "user_input", "content": content}


def make_model_output_step(text: str) -> dict[str, Any]:
    return {"type": "model_output", "content": [{"type": "text", "text": text}]}


def make_function_result_step(
    call_id: str,
    name: str,
    result_text: str,
    *,
    is_error: bool = False,
) -> dict[str, Any]:
    step: dict[str, Any] = {
        "type": "function_result",
        "call_id": call_id,
        "name": name,
        "result": [{"type": "text", "text": result_text}],
    }
    if is_error:
        step["is_error"] = True
    return step


def _extract_text_from_object(obj: Any, *, separator: str, depth: int) -> str:
    for attr in ("text", "thinking", "content", "summary"):
        if not hasattr(obj, attr):
            continue
        val = getattr(obj, attr, None)
        if callable(val):
            continue
        if val is not None:
            extracted = extract_text_from_content(val, separator=separator, _depth=depth + 1)
            if extracted:
                return extracted
        if attr in ("text", "thinking"):
            return ""
    if hasattr(obj, "model_dump") and callable(obj.model_dump):
        dumped = obj.model_dump(exclude_none=True)
        if isinstance(dumped, (dict, list, tuple, str)):
            return extract_text_from_content(dumped, separator=separator, _depth=depth + 1)
        return ""
    if isinstance(obj, (int, float, bool)):
        return str(obj)
    if is_dataclass(obj) or hasattr(obj, "__dict__") or hasattr(obj, "__slots__"):
        return ""
    return ""


def extract_text_from_content(content: Any, *, separator: str = "\n", _depth: int = 0) -> str:
    """Recursively unwrap plain text from strings, dicts, lists, and SDK/Pydantic content models."""
    if content is None or _depth > 8:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (bytes, bytearray)):
        return content.decode("utf-8", errors="replace")
    if isinstance(content, (list, tuple)):
        parts: list[str] = []
        for item in content:
            extracted = extract_text_from_content(item, separator=separator, _depth=_depth + 1)
            if extracted:
                parts.append(extracted)
        return separator.join(parts)
    if isinstance(content, dict):
        for key in ("text", "thinking", "content", "summary"):
            if key in content:
                return extract_text_from_content(content.get(key), separator=separator, _depth=_depth + 1)
        return ""
    return _extract_text_from_object(content, separator=separator, depth=_depth)


def inject_run_isolation_nonce(
    system_instruction: str,
    run_isolation_id: str | None = None,
) -> tuple[str, str]:
    """Append a per-run nonce so KV-cache hit metrics stay isolated across runs."""
    nonce = (run_isolation_id or uuid.uuid4().hex).strip()
    marker = f"\n\n<!-- Run-Isolation-ID: {nonce} -->\n"
    if f"Run-Isolation-ID: {nonce}" in system_instruction:
        return system_instruction, nonce
    return system_instruction.rstrip() + marker, nonce


def load_api_key(*, keychain_service: str = "GEMINI_API_KEY") -> str:
    """Load GEMINI_API_KEY from env var, native OS secret store, or 0600 fallback config.

    The secret value is never printed, logged, or embedded in exception messages.
    """
    from stratum.secrets import load_api_key as _load_secret_api_key

    return _load_secret_api_key(keychain_service=keychain_service)



def build_create_kwargs(
    *,
    model: str,
    system_instruction: str,
    tools: list[dict[str, Any]],
    input_steps: list[dict[str, Any]],
    thinking_level: str = DEFAULT_THINKING_LEVEL,
    stream: bool = False,
    max_output_tokens: int | None = None,
) -> dict[str, Any]:
    """Build exact `client.interactions.create(...)` keyword payload for google-genai >= 3.5.0."""
    gen_cfg: dict[str, Any] = {
        "thinking_level": thinking_level,
        "thinking_summaries": "auto",
    }
    eff_max_out = (
        int(max_output_tokens)
        if max_output_tokens is not None
        else (
            DEFAULT_HIGH_THINKING_MAX_OUTPUT_TOKENS
            if str(thinking_level or "").strip().lower() in ("high", "xhigh")
            else None
        )
    )
    if eff_max_out is not None and eff_max_out > 0:
        gen_cfg["max_output_tokens"] = eff_max_out
    return {
        "model": model,
        "store": False,
        "system_instruction": system_instruction,
        "tools": tools,
        "input": input_steps,
        "generation_config": gen_cfg,
        "stream": stream,
    }


def _ev_get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _apply_step_delta(builders: dict[int, dict[str, Any]], step_order: list[int], idx: int, delta: Any) -> None:
    d_type = str(_ev_get(delta, "type", "") or "")
    if idx not in builders:
        inferred = (
            "function_call"
            if d_type == "arguments_delta"
            else ("thought" if d_type in ("thought_signature", "thought_summary") else "model_output")
        )
        step_order.append(idx)
        builders[idx] = {
            "type": inferred,
            "base": {"type": inferred},
            "text_chunks": [],
            "arg_chunks": [],
            "signature_chunks": [],
            "summary_items": [],
        }
    b = builders[idx]
    if d_type == "text":
        txt = extract_text_from_content(_ev_get(delta, "text"), separator="")
        if txt:
            b["text_chunks"].append(txt)
    elif d_type == "arguments_delta":
        chunk = _ev_get(delta, "arguments")
        if chunk is not None:
            b["arg_chunks"].append(str(chunk))
    elif d_type == "thought_signature":
        sig = _ev_get(delta, "signature")
        if sig:
            b["signature_chunks"].append(str(sig))
    elif d_type == "thought_summary":
        content = _ev_get(delta, "content")
        if content is None:
            content = _ev_get(delta, "text")
        if content is not None:
            b["summary_items"].extend(_normalize_content_list(content))


def _finalize_stream_builders(
    builders: dict[int, dict[str, Any]],
    step_order: list[int],
) -> list[dict[str, Any]]:
    assembled: list[dict[str, Any]] = []
    for idx in sorted(step_order):
        b = builders[idx]
        stype = b["type"]
        base = b["base"]
        if stype == "function_call":
            raw_args_str = "".join(b["arg_chunks"]).strip()
            parsed_args = dict(base.get("arguments") or {})
            if raw_args_str:
                try:
                    loaded = json.loads(raw_args_str)
                    parsed_args = loaded if isinstance(loaded, dict) else {"raw": loaded}
                except json.JSONDecodeError:
                    parsed_args = dict(base.get("arguments") or {})
            assembled.append({
                "type": "function_call",
                "id": str(base.get("id") or f"fc_{idx}"),
                "name": str(base.get("name") or ""),
                "arguments": parsed_args,
            })
        elif stype == "thought":
            th: dict[str, Any] = {"type": "thought"}
            sig = "".join(b["signature_chunks"])
            if sig:
                th["signature"] = sig
            if b["summary_items"]:
                merged = "".join(
                    extract_text_from_content(it, separator="")
                    for it in b["summary_items"]
                    if isinstance(it, dict) and (it.get("type") == "text" or "text" in it)
                )
                th["summary"] = [{"type": "text", "text": merged}] if merged else b["summary_items"]
            assembled.append(th)
        elif stype == "model_output":
            text = "".join(b["text_chunks"])
            assembled.append({
                "type": "model_output",
                "content": [{"type": "text", "text": text}] if text else [],
            })
        else:
            assembled.append(base)
    return assembled


def _emit_step_delta_event(on_event: EventCallback | None, idx: int, delta: Any) -> None:
    if on_event is None:
        return
    d_type = str(_ev_get(delta, "type", "") or "")
    if d_type == "text":
        txt = extract_text_from_content(_ev_get(delta, "text"), separator="")
        if txt:
            emit_event(on_event, "text_delta", text=txt, index=idx)
    elif d_type == "thought_summary":
        content = _ev_get(delta, "content")
        if content is None:
            content = _ev_get(delta, "text")
        summary_txt = extract_text_from_content(content, separator="\n\n") if content is not None else ""
        if summary_txt:
            emit_event(on_event, "thought_delta", text=summary_txt, index=idx)


def _flush_stream_hop(
    builders: dict[int, dict[str, Any]],
    step_order: list[int],
    completed_steps: list[dict[str, Any]],
    total_usage: TokenUsage,
    *,
    hop_usage: Any,
    interaction: Any = None,
) -> None:
    hop_steps = _finalize_stream_builders(builders, step_order)
    if not hop_steps and interaction is not None:
        raw_steps = _ev_get(interaction, "steps") or _ev_get(interaction, "outputs")
        if raw_steps:
            hop_steps = [normalize_step(s) for s in raw_steps]
    if hop_steps:
        completed_steps.extend(hop_steps)
    inter_usage = _ev_get(interaction, "usage") if interaction is not None else None
    eff_usage = inter_usage if inter_usage is not None else hop_usage
    if eff_usage is not None:
        _add_token_usage(total_usage, TokenUsage.from_api_usage(eff_usage))
    builders.clear()
    step_order.clear()


def accumulate_stream_events(
    stream_iter: Any,
    *,
    t0: float | None = None,
    on_event: EventCallback | None = None,
) -> LLMCallResponse:
    """Assemble full Interactions API steps, cumulative multi-hop usage, status, and TTFT from SSE."""
    start_ts = t0 if t0 is not None else time.monotonic()
    ttft_ms: float | None = None
    final_status = "completed"
    total_usage = TokenUsage()
    hop_usage: Any = None
    completed_steps: list[dict[str, Any]] = []
    step_order: list[int] = []
    builders: dict[int, dict[str, Any]] = {}

    for event in stream_iter:
        ev_type = str(_ev_get(event, "event_type", "") or "")
        if ev_type == "error":
            raise RuntimeError(f"Gemini Interactions stream error: {_ev_get(event, 'error')}")
        if ev_type in ("interaction.created", "interaction.start") and (builders or hop_usage is not None):
            _flush_stream_hop(builders, step_order, completed_steps, total_usage, hop_usage=hop_usage)
            hop_usage = None
        elif ev_type == "step.start":
            if ttft_ms is None:
                ttft_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            idx = int(_ev_get(event, "index", len(step_order)))
            raw_step = _ev_get(event, "step")
            step_dict = normalize_step(raw_step) if raw_step is not None else {"type": "unknown"}
            stype = str(step_dict.get("type") or "unknown")
            builder: dict[str, Any] = {
                "type": stype,
                "base": step_dict,
                "text_chunks": [extract_text_from_content(step_dict.get("content"))] if stype == "model_output" and step_dict.get("content") else [],
                "arg_chunks": [],
                "signature_chunks": [str(step_dict["signature"])] if stype == "thought" and step_dict.get("signature") else [],
                "summary_items": list(step_dict.get("summary") or []) if stype == "thought" else [],
            }
            if idx not in builders:
                step_order.append(idx)
            builders[idx] = builder
        elif ev_type == "step.delta":
            if ttft_ms is None:
                ttft_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            delta = _ev_get(event, "delta")
            if delta is not None:
                idx = int(_ev_get(event, "index", 0))
                _apply_step_delta(builders, step_order, idx, delta)
                _emit_step_delta_event(on_event, idx, delta)
        elif ev_type == "step.stop":
            u = _ev_get(event, "usage")
            if u is not None:
                hop_usage = u
        elif ev_type == "interaction.status_update":
            if _ev_get(event, "status") or _ev_get(event, "finish_reason"):
                final_status = _normalize_gemini_status(_ev_get(event, "status"), _ev_get(event, "finish_reason"))
            if _ev_get(event, "usage") is not None:
                hop_usage = _ev_get(event, "usage")
        elif ev_type == "interaction.completed":
            inter = _ev_get(event, "interaction")
            if inter is not None and (_ev_get(inter, "status") or _ev_get(inter, "finish_reason")):
                final_status = _normalize_gemini_status(_ev_get(inter, "status"), _ev_get(inter, "finish_reason"))
            _flush_stream_hop(builders, step_order, completed_steps, total_usage, hop_usage=hop_usage, interaction=inter)
            hop_usage = None

    if builders or hop_usage is not None:
        _flush_stream_hop(builders, step_order, completed_steps, total_usage, hop_usage=hop_usage)
    return LLMCallResponse(
        steps=completed_steps,
        usage=total_usage,
        wall_ms=round((time.monotonic() - start_ts) * 1000.0, 2),
        ttft_ms=ttft_ms,
        status=final_status,
    )


class GeminiInteractionsClient:
    """Live Google GenAI SDK >= 3.5.0 stateless Interactions API client (`store=False`)."""

    provider_id = "gemini"

    def __init__(self, api_key: str) -> None:
        from google import genai

        self._client = genai.Client(api_key=api_key)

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
        clean_steps, _ = sanitize_transcript_for_call(input_steps, target_provider="gemini")
        gemini_steps = _prepare_gemini_wire_steps(strip_media_metadata_for_gemini(clean_steps))
        kwargs = build_create_kwargs(
            model=model,
            system_instruction=system_instruction,
            tools=tools,
            input_steps=gemini_steps,
            thinking_level=thinking_level,
            stream=stream,
            max_output_tokens=max_output_tokens,
        )
        t0 = time.monotonic()

        if not stream:
            interaction = call_with_retry(lambda: self._client.interactions.create(**kwargs))
            wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
            raw_steps = getattr(interaction, "steps", None) or getattr(interaction, "outputs", None) or []
            steps = [normalize_step(st) for st in raw_steps]
            usage = TokenUsage.from_api_usage(getattr(interaction, "usage", None))
            if on_event is not None:
                for idx, st in enumerate(steps):
                    if st.get("type") == "thought" and st.get("summary"):
                        summary_txt = extract_text_from_content(st["summary"], separator="\n\n")
                        if summary_txt:
                            emit_event(on_event, "thought_delta", text=summary_txt, index=idx)
                    elif st.get("type") == "model_output":
                        out_txt = extract_text_from_content(st.get("content"))
                        if out_txt:
                            emit_event(on_event, "text_delta", text=out_txt, index=idx)
            status = _normalize_gemini_status(
                getattr(interaction, "status", "completed"),
                getattr(interaction, "finish_reason", None),
            )
            return LLMCallResponse(
                steps=steps,
                usage=usage,
                wall_ms=wall_ms,
                ttft_ms=None,
                status=status,
            )

        stream_iter = call_with_retry(lambda: self._client.interactions.create(**kwargs))
        return accumulate_stream_events(stream_iter, t0=t0, on_event=on_event)
