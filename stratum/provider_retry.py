"""Bounded Retry-After backoff for transient provider failures + prefill-vs-stream timeout separation."""
from __future__ import annotations

import email.utils
import logging
import random
import time
import urllib.error
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, TypeVar

logger = logging.getLogger(__name__)
T = TypeVar("T")

RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504, 529})


@dataclass(frozen=True)
class TimeoutProfile:
    """Separate prompt-prefill wait (before first byte) from dead mid-stream socket idle timeout."""

    prefill_timeout_s: float = 180.0
    stream_idle_timeout_s: float = 45.0


def timeout_profile_for_provider(provider_id: str, *, override_s: float | None = None) -> TimeoutProfile:
    pid = (provider_id or "").strip().lower()
    if pid in ("ollama", "lmstudio", "openai_compat"):
        prefill = float(override_s) if override_s is not None else 300.0
        return TimeoutProfile(prefill_timeout_s=max(30.0, prefill), stream_idle_timeout_s=60.0)
    prefill = float(override_s) if override_s is not None else 180.0
    return TimeoutProfile(prefill_timeout_s=max(15.0, prefill), stream_idle_timeout_s=45.0)


def parse_retry_after(header_val: str | None) -> float | None:
    """Parse HTTP `Retry-After` (delta seconds or RFC-7231 HTTP-date) into non-negative seconds."""
    raw = (header_val or "").strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        return max(0.0, secs) if secs == secs else None
    except ValueError as exc:
        logger.debug("Retry-After not numeric (%r): %s", raw, exc)
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError) as exc:
        logger.debug("Retry-After not HTTP-date (%r): %s", raw, exc)
        return None


def _extract_retry_info(exc: BaseException) -> tuple[bool, int | None, float | None]:
    if isinstance(exc, urllib.error.HTTPError):
        code = int(exc.code)
        hdrs = getattr(exc, "headers", None)
        ra = parse_retry_after(hdrs.get("Retry-After") if hdrs is not None else None)
        return code in RETRYABLE_HTTP_CODES, code, ra
    if isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return True, None, None
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if isinstance(status, int) and status in RETRYABLE_HTTP_CODES:
        resp = getattr(exc, "response", None)
        hdrs = getattr(resp, "headers", None) if resp is not None else None
        ra = parse_retry_after(hdrs.get("Retry-After") if hdrs is not None else None)
        return True, status, ra
    msg_low = str(exc).lower()
    if any(tok in msg_low for tok in ("429", "rate limit", "resource_exhausted", "temporarily unavailable", "503", "529", "overloaded")):
        return True, 429 if ("429" in msg_low or "rate" in msg_low or "resource_exhausted" in msg_low) else 503, None
    return False, None, None


def set_response_socket_timeout(resp: Any, timeout_s: float) -> None:
    """Switch an open HTTPResponse's underlying socket from prefill timeout to stream-idle timeout."""
    try:
        fp = getattr(resp, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(float(timeout_s))
    except OSError as exc:
        logger.debug("Could not adjust streaming socket timeout: %s", exc)


def call_with_retry(
    fn: Callable[[], T],
    *,
    max_retries: int = 3,
    base_delay_s: float = 0.5,
    max_delay_s: float = 15.0,
    cancel_token: Any = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    on_retry: Callable[[int, int | None, float], None] | None = None,
) -> T:
    """Execute a provider call with bounded Retry-After backoff on transient failures."""
    attempt = 0
    while True:
        try:
            return fn()
        except Exception as exc:
            retryable, code, retry_after = _extract_retry_info(exc)
            if not retryable or attempt >= max_retries:
                raise
            if cancel_token is not None and cancel_token.is_cancelled():
                raise
            attempt += 1
            exp_delay = min(max_delay_s, base_delay_s * (2 ** (attempt - 1)))
            jitter = random.uniform(0.0, min(0.25, exp_delay * 0.25))
            delay = min(max_delay_s, retry_after if retry_after is not None else (exp_delay + jitter))
            if on_retry is not None:
                on_retry(attempt, code, delay)
            logger.info("Transient provider error (code=%s); retrying attempt %d/%d in %.2fs", code, attempt, max_retries, delay)
            sleep_fn(delay)


__all__ = [
    "RETRYABLE_HTTP_CODES",
    "TimeoutProfile",
    "call_with_retry",
    "parse_retry_after",
    "set_response_socket_timeout",
    "timeout_profile_for_provider",
]
