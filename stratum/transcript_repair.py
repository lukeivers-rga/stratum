"""Self-healing transcript repair: orphaned tool calls, cross-provider signatures, and safety isolation."""
from __future__ import annotations

import copy
from typing import Any

_SAFETY_STATUSES = frozenset({
    "safety",
    "blocked",
    "content_filter",
    "recitation",
    "refusal",
    "prohibited_content",
})


def repair_orphaned_tool_calls(
    steps: list[dict[str, Any]],
    *,
    reason: str = "interrupted_before_completion",
) -> tuple[list[dict[str, Any]], int]:
    """Ensure every `function_call` has a matching `function_result`, injecting synthetic results for orphans."""
    matched_ids: set[str] = {
        str(st.get("call_id") or "")
        for st in steps
        if isinstance(st, dict) and st.get("type") == "function_result" and st.get("call_id")
    }
    out: list[dict[str, Any]] = []
    pending_orphans: list[dict[str, Any]] = []
    repaired_count = 0

    def _flush_orphans() -> None:
        nonlocal repaired_count
        for call in pending_orphans:
            cid = str(call.get("id") or "")
            name = str(call.get("name") or "tool")
            out.append({
                "type": "function_result",
                "call_id": cid,
                "name": name,
                "result": [{"type": "text", "text": f"[Interrupted tool call `{name}` repaired automatically: {reason}]"}],
                "is_error": True,
            })
            repaired_count += 1
        pending_orphans.clear()

    for st in steps:
        if not isinstance(st, dict):
            continue
        stype = st.get("type")
        if stype == "function_call":
            out.append(copy.deepcopy(st))
            cid = str(st.get("id") or "")
            if cid and cid not in matched_ids:
                pending_orphans.append(st)
        elif stype == "function_result":
            out.append(copy.deepcopy(st))
        else:
            if pending_orphans:
                _flush_orphans()
            out.append(copy.deepcopy(st))

    if pending_orphans:
        _flush_orphans()
    return out, repaired_count


def normalize_steps_for_provider(
    steps: list[dict[str, Any]],
    *,
    target_provider: str,
    source_provider: str = "",
) -> list[dict[str, Any]]:
    """Strip foreign vendor-specific reasoning signatures while preserving portable text/summaries."""
    tgt = (target_provider or "gemini").strip().lower()
    src = (source_provider or "").strip().lower()
    out: list[dict[str, Any]] = []

    for st in steps:
        if not isinstance(st, dict):
            continue
        cloned = copy.deepcopy(st)
        stype = cloned.get("type")
        if stype == "thought":
            step_prov = str(cloned.get("provider") or src or "").strip().lower()
            # Foreign or non-Gemini reasoning signatures must NEVER be sent verbatim to another provider.
            foreign_sig = bool(step_prov and step_prov != tgt) or (tgt != "gemini")
            if foreign_sig:
                cloned.pop("signature", None)
            cloned.pop("provider", None)
            if not cloned.get("summary") and not cloned.get("signature"):
                continue
        else:
            cloned.pop("provider", None)
        out.append(cloned)
    return out


def is_safety_rejection(
    status: str = "",
    *,
    finish_reason: str = "",
    error_message: str = "",
) -> bool:
    """Detect upstream safety/content-filter/refusal rejections so callers isolate them from history."""
    for raw in (status, finish_reason):
        clean = (raw or "").strip().lower()
        if clean in _SAFETY_STATUSES or "safety" in clean or "content_filter" in clean:
            return True
    err_low = (error_message or "").lower()
    return any(tok in err_low for tok in ("prohibited_content", "safety_filter", "content_filter", "blocked by safety"))


def sanitize_transcript_for_call(
    steps: list[dict[str, Any]],
    *,
    target_provider: str = "gemini",
    source_provider: str = "",
) -> tuple[list[dict[str, Any]], int]:
    """Single self-healing transcript choke point: repair orphaned calls + normalize vendor signatures."""
    repaired, count = repair_orphaned_tool_calls(steps)
    normalized = normalize_steps_for_provider(
        repaired,
        target_provider=target_provider,
        source_provider=source_provider,
    )
    return normalized, count


__all__ = [
    "is_safety_rejection",
    "normalize_steps_for_provider",
    "repair_orphaned_tool_calls",
    "sanitize_transcript_for_call",
]
