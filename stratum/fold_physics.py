"""Real-physics KV-cache breakeven folding, active-model context windows, and behavioral progress breakers."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from stratum.budget import _LOCAL_ZERO_COST_PROVIDERS, _lookup_model_pricing

MODEL_CONTEXT_WINDOWS: dict[str, int] = {
    "gemini-4-neon": 1_048_576,
    "gemini-3.5-flash": 1_048_576,
    "gemini-3.5-flash-lite": 1_048_576,
    "gemini-3.1-pro-preview": 1_048_576,
    "gemini-3.1-flash-lite-preview": 1_048_576,
    "gemini-2.5-pro": 1_048_576,
    "gemini-2.5-flash": 1_048_576,
    "gemini-2.5-flash-lite": 1_048_576,
    "claude-sonnet-4-6": 200_000,
    "claude-sonnet-4-5": 200_000,
    "claude-opus-4-6": 200_000,
    "claude-haiku-4-5": 200_000,
    "gpt-5": 400_000,
    "gpt-5-mini": 400_000,
    "gpt-4.1": 1_047_576,
    "gpt-4.1-mini": 1_047_576,
    "gpt-4o": 128_000,
    "gpt-4o-mini": 128_000,
    "o3": 200_000,
    "o4-mini": 200_000,
    "ollama": 65_536,
    "lmstudio": 65_536,
    "openai_compat": 128_000,
}
DEFAULT_CONTEXT_WINDOW = 200_000
CONTEXT_PRESSURE_RATIO = 0.80


def get_model_context_window(model: str, provider: str = "gemini") -> int:
    """Return the active model's effective input context window in tokens."""
    clean = (model or "").strip().lower()
    if clean in MODEL_CONTEXT_WINDOWS:
        return MODEL_CONTEXT_WINDOWS[clean]
    for prefix, limit in MODEL_CONTEXT_WINDOWS.items():
        if clean.startswith(prefix):
            return limit
    prov = (provider or "").strip().lower()
    if prov in MODEL_CONTEXT_WINDOWS:
        return MODEL_CONTEXT_WINDOWS[prov]
    if prov == "gemini":
        return 1_048_576
    return DEFAULT_CONTEXT_WINDOW


@dataclass(frozen=True)
class FoldDecision:
    """Physics-grounded folding decision with economic & context-window telemetry."""

    should_fold: bool
    reason: str
    working_tokens: int
    context_window: int
    pressure_ratio: float
    est_savings_usd: float = 0.0
    est_rewrite_cost_usd: float = 0.0


def evaluate_context_pressure(
    working_tokens: int,
    *,
    model: str,
    provider: str = "gemini",
    pressure_threshold: float = CONTEXT_PRESSURE_RATIO,
) -> FoldDecision:
    """Mid-turn fold triggers ONLY on genuine active-model context-window pressure."""
    win = max(4096, get_model_context_window(model, provider))
    ratio = working_tokens / float(win)
    if ratio >= pressure_threshold:
        return FoldDecision(True, "context_pressure", working_tokens, win, round(ratio, 4))
    return FoldDecision(False, "within_context_window", working_tokens, win, round(ratio, 4))


def evaluate_boundary_breakeven(
    *,
    fold_tokens: int,
    est_summary_tokens: int,
    remaining_turns: int = 3,
    model: str = "gemini-4-neon",
    provider: str = "gemini",
    distill_cost_usd: float = 0.002,
    working_tokens: int | None = None,
) -> FoldDecision:
    """Natural-boundary fold: fold iff net cached-token savings beat cache-rewrite + distill cost."""
    eff_working = working_tokens if working_tokens is not None else fold_tokens
    win = max(4096, get_model_context_window(model, provider))
    ratio = eff_working / float(win)
    if fold_tokens <= 0 or est_summary_tokens >= fold_tokens:
        return FoldDecision(False, "no_token_reduction", eff_working, win, round(ratio, 4))
    if ratio >= CONTEXT_PRESSURE_RATIO:
        return FoldDecision(True, "context_pressure", eff_working, win, round(ratio, 4))
    if (provider or "").strip().lower() in _LOCAL_ZERO_COST_PROVIDERS:
        # Local models have zero API dollar cost; fold at boundaries only under real KV-RAM pressure (>50%).
        should = ratio >= 0.50 and (fold_tokens - est_summary_tokens) >= 4096
        return FoldDecision(should, "local_kv_pressure" if should else "local_cache_warm", eff_working, win, round(ratio, 4))

    pricing = _lookup_model_pricing(model, provider=provider)
    rate_cached = pricing["input_cached"] / 1_000_000.0
    # Cache rewrite cost: uncached input rate (Anthropic ephemeral writes add 1.25x).
    default_write_mult = 1.25 if (provider or "").strip().lower() == "anthropic" else 1.0
    write_per_1m = pricing.get("input_cache_write", pricing["input_uncached"] * default_write_mult)
    rate_write = write_per_1m / 1_000_000.0

    k_rem = max(1, int(remaining_turns))
    savings = k_rem * (fold_tokens - est_summary_tokens) * rate_cached
    rewrite_cost = (est_summary_tokens * rate_write) + max(0.0, float(distill_cost_usd))
    profitable = savings > rewrite_cost
    return FoldDecision(
        should_fold=profitable,
        reason="cache_breakeven_positive" if profitable else "cache_breakeven_negative",
        working_tokens=eff_working,
        context_window=win,
        pressure_ratio=round(ratio, 4),
        est_savings_usd=round(savings, 6),
        est_rewrite_cost_usd=round(rewrite_cost, 6),
    )


def should_fold_for_physics(
    *,
    working_tokens: int,
    model: str,
    provider: str = "gemini",
    at_natural_boundary: bool = False,
    est_summary_tokens: int | None = None,
    remaining_turns: int = 3,
    explicit_token_override: int | None = None,
) -> FoldDecision:
    """Unified physics-first folding gate (honoring explicit caller override only when set)."""
    win = max(4096, get_model_context_window(model, provider))
    if explicit_token_override is not None and explicit_token_override > 0:
        hit = working_tokens >= int(explicit_token_override)
        return FoldDecision(
            hit,
            "explicit_override" if hit else "below_override",
            working_tokens,
            win,
            round(working_tokens / float(win), 4),
        )
    if not at_natural_boundary:
        return evaluate_context_pressure(working_tokens, model=model, provider=provider)
    est_sum = est_summary_tokens if est_summary_tokens is not None else max(400, min(2500, working_tokens // 6))
    return evaluate_boundary_breakeven(
        fold_tokens=working_tokens,
        est_summary_tokens=est_sum,
        remaining_turns=remaining_turns,
        model=model,
        provider=provider,
        working_tokens=working_tokens,
    )


class ProgressCircuitBreaker:
    """Behavioral non-progress breaker halting identical loops, A->B->A->B ping-pong, error storms, and fold loops."""

    def __init__(
        self,
        *,
        max_identical_calls: int = 3,
        max_consecutive_errors: int = 5,
        max_fold_aborts: int = 2,
    ) -> None:
        self.max_identical_calls = max(2, int(max_identical_calls))
        self.max_consecutive_errors = max(2, int(max_consecutive_errors))
        self.max_fold_aborts = max(1, int(max_fold_aborts))
        self._recent_fingerprints: list[str] = []
        self._consecutive_errors = 0
        self._fold_aborts = 0

    @staticmethod
    def _fingerprint(name: str, args: dict[str, Any], result_text: str) -> str:
        args_h = hashlib.sha256(json.dumps(args or {}, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]
        res_h = hashlib.sha256((result_text or "")[:1024].encode("utf-8")).hexdigest()[:12]
        return f"{name}:{args_h}:{res_h}"

    def record_fold_aborted(self) -> tuple[str | None, bool]:
        """Record an aborted compaction fold; halt if repeated compaction loops occur."""
        self._fold_aborts += 1
        if self._fold_aborts >= self.max_fold_aborts:
            return (
                "CIRCUIT_BREAKER (compaction_loop): Context fold aborted repeatedly without token reduction. "
                "Stop attempting to fold and return concise verified progress.",
                True,
            )
        return None, False

    def record(
        self,
        name: str,
        args: dict[str, Any],
        result_text: str,
        *,
        is_error: bool,
    ) -> tuple[str | None, bool]:
        """Record one tool execution regardless of is_error; return `(message, should_halt)`."""
        fp = self._fingerprint(name, args, result_text)
        self._recent_fingerprints.append(fp)
        if len(self._recent_fingerprints) > 12:
            self._recent_fingerprints = self._recent_fingerprints[-12:]

        if is_error:
            self._consecutive_errors += 1
        else:
            self._consecutive_errors = 0

        # 1. Identical repeating tool call + identical outcome (even when is_error=False!)
        tail_n = self._recent_fingerprints[-self.max_identical_calls :]
        if len(tail_n) == self.max_identical_calls and len(set(tail_n)) == 1:
            return (
                f"CIRCUIT_BREAKER (identical_loop): `{name}` repeated {self.max_identical_calls}x with identical "
                "arguments and outcome. Stop retrying the same call and change strategy or report a blocker receipt.",
                True,
            )

        # 2. Alternating A -> B -> A -> B ping-pong non-progress loop
        if len(self._recent_fingerprints) >= 4:
            a1, b1, a2, b2 = self._recent_fingerprints[-4:]
            if a1 == a2 and b1 == b2 and a1 != b1:
                return (
                    f"CIRCUIT_BREAKER (ping_pong_loop): Alternating repeating calls (`{a1.split(':')[0]}` <-> "
                    f"`{b1.split(':')[0]}`) made zero observable progress. Break the cycle and conclude or escalate.",
                    True,
                )

        # 3. Sustained consecutive error storm across tools
        if self._consecutive_errors >= self.max_consecutive_errors:
            return (
                f"CIRCUIT_BREAKER (error_storm): {self._consecutive_errors} consecutive tool errors without "
                "recovery. Halt retries and return a Blocker Receipt with exact error outputs.",
                True,
            )

        # Gentle warning when an identical call happens twice in a row
        if len(self._recent_fingerprints) >= 2 and self._recent_fingerprints[-1] == self._recent_fingerprints[-2]:
            return (
                f"CIRCUIT_BREAKER_WARNING (non_progress): `{name}` returned the exact same output twice in a row; "
                "vary your strategy before calling it again.",
                False,
            )
        return None, False


__all__ = [
    "CONTEXT_PRESSURE_RATIO",
    "DEFAULT_CONTEXT_WINDOW",
    "FoldDecision",
    "MODEL_CONTEXT_WINDOWS",
    "ProgressCircuitBreaker",
    "evaluate_boundary_breakeven",
    "evaluate_context_pressure",
    "get_model_context_window",
    "should_fold_for_physics",
]
