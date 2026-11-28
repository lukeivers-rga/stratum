"""Stratum: Multi-provider context-stack, folding, mechanical gate, and permanent-thread harness."""
from __future__ import annotations

__version__ = "1.0.0"

from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_GLOBAL_CAP_USD,
    DEFAULT_MODEL,
    MODEL_PRICING_PER_1M,
    BudgetExceededError,
    BudgetLedger,
    BudgetedBackend,
    GeminiInteractionsClient,
    InteractionsBackend,
    LLMCallResponse,
    TokenUsage,
    accumulate_stream_events,
    build_create_kwargs,
    calculate_cost_usd,
    estimate_tokens,
    inject_run_isolation_nonce,
)
from stratum.secrets import load_api_key
from stratum.terrain import TerrainReport, compile_terrain_map

__all__ = [
    "__version__",
    "DEFAULT_MODEL",
    "DEFAULT_DISTILLER_MODEL",
    "DEFAULT_GLOBAL_CAP_USD",
    "MODEL_PRICING_PER_1M",
    "BudgetExceededError",
    "BudgetLedger",
    "BudgetedBackend",
    "GeminiInteractionsClient",
    "InteractionsBackend",
    "LLMCallResponse",
    "TokenUsage",
    "accumulate_stream_events",
    "build_create_kwargs",
    "calculate_cost_usd",
    "estimate_tokens",
    "inject_run_isolation_nonce",
    "load_api_key",
    "TerrainReport",
    "compile_terrain_map",
]
