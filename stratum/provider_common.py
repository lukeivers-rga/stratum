"""Shared provider catalog, SSRF-safe base_url validation, and pure-stdlib HTTP/SSE helpers."""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterator

from stratum.engine import DEFAULT_DISTILLER_MODEL, DEFAULT_MODEL
from stratum.security import scrub_secrets

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_BUILTIN_REMOTE_HOSTS = frozenset({"api.anthropic.com", "api.openai.com", "openrouter.ai"})
_MAX_SSE_BYTES = 16 * 1024 * 1024
_UNSAFE_URL_RE = re.compile(r"[\x00-\x1f\x7f\s\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]")
_SECRET_LEAK_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_-]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{12,}"
    r"|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|Bearer\s+[A-Za-z0-9._+/=-]{10,})"
)


@dataclass(frozen=True)
class ProviderSpec:
    provider_id: str
    label: str
    default_model: str
    default_fast_model: str
    default_base_url: str
    api_key_env: str
    requires_api_key: bool
    is_local: bool
    cache_mode: str
    cache_label: str

    def to_public_dict(self, *, api_key_configured: bool, api_key_source: str) -> dict[str, Any]:
        return {
            "id": self.provider_id,
            "label": self.label,
            "default_model": self.default_model,
            "default_fast_model": self.default_fast_model,
            "default_base_url": self.default_base_url,
            "requires_api_key": self.requires_api_key,
            "api_key_env": self.api_key_env,
            "api_key_configured": api_key_configured,
            "api_key_source": api_key_source,
            "is_local": self.is_local,
            "cache_support": {"mode": self.cache_mode, "label": self.cache_label},
        }


PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "gemini": ProviderSpec(
        provider_id="gemini",
        label="Gemini",
        default_model=DEFAULT_MODEL,
        default_fast_model=DEFAULT_DISTILLER_MODEL,
        default_base_url="",
        api_key_env="GEMINI_API_KEY",
        requires_api_key=True,
        is_local=False,
        cache_mode="implicit_95",
        cache_label="Implicit KV cache (up to 95% off >= 6,145 tok)",
    ),
    "anthropic": ProviderSpec(
        provider_id="anthropic",
        label="Anthropic",
        default_model="claude-sonnet-4-5",
        default_fast_model="claude-haiku-4-5",
        default_base_url="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
        requires_api_key=True,
        is_local=False,
        cache_mode="explicit_ephemeral_90",
        cache_label="Explicit ephemeral cache (90% off reads on Tier-1 prefix)",
    ),
    "openai": ProviderSpec(
        provider_id="openai",
        label="OpenAI",
        default_model="gpt-4.1",
        default_fast_model="gpt-4.1-mini",
        default_base_url="https://api.openai.com/v1",
        api_key_env="OPENAI_API_KEY",
        requires_api_key=True,
        is_local=False,
        cache_mode="automatic_50_90",
        cache_label="Automatic prompt caching (50-90% off repeated prefix)",
    ),
    "openrouter": ProviderSpec(
        provider_id="openrouter",
        label="OpenRouter",
        default_model="anthropic/claude-sonnet-4.5",
        default_fast_model="google/gemini-2.5-flash",
        default_base_url="https://openrouter.ai/api/v1",
        api_key_env="OPENROUTER_API_KEY",
        requires_api_key=True,
        is_local=False,
        cache_mode="automatic_50_90",
        cache_label="Upstream provider caching (varies by routed model)",
    ),
    "ollama": ProviderSpec(
        provider_id="ollama",
        label="Ollama (local)",
        default_model="qwen2.5-coder:14b",
        default_fast_model="qwen2.5-coder:7b",
        default_base_url="http://127.0.0.1:11434/v1",
        api_key_env="",
        requires_api_key=False,
        is_local=True,
        cache_mode="local_kv_zero_cost",
        cache_label="Local KV prefix reuse ($0.00 local inference)",
    ),
    "lmstudio": ProviderSpec(
        provider_id="lmstudio",
        label="LM Studio (local)",
        default_model="local-model",
        default_fast_model="local-model",
        default_base_url="http://127.0.0.1:1234/v1",
        api_key_env="",
        requires_api_key=False,
        is_local=True,
        cache_mode="local_kv_zero_cost",
        cache_label="Local KV prefix reuse ($0.00 local inference)",
    ),
}

PROVIDER_ORDER: tuple[str, ...] = ("gemini", "anthropic", "openai", "openrouter", "ollama", "lmstudio")


def get_provider_spec(provider_id: str) -> ProviderSpec:
    pid = (provider_id or "gemini").strip().lower()
    if pid not in PROVIDER_SPECS:
        raise ValueError(f"Unsupported provider: {provider_id!r}. Choose one of: {', '.join(PROVIDER_ORDER)}.")
    return PROVIDER_SPECS[pid]


def infer_provider_from_model(model: str, explicit_provider: str = "") -> str:
    ep = (explicit_provider or "").strip().lower()
    if ep in PROVIDER_SPECS:
        return ep
    low = (model or "").strip().lower()
    if low.startswith("gemini"):
        return "gemini"
    if low.startswith("claude"):
        return "anthropic"
    if "/" in low:
        return "openrouter"
    if low.startswith(("gpt-", "o1", "o3", "o4")):
        return "openai"
    if ":" in low or low.startswith("local-"):
        return "ollama"
    return "gemini"


def _is_forbidden_remote_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (not ip_obj.is_global) or ip_obj.is_multicast


def _check_host_ips(host: str, port: int, *, allow_loopback_only: bool, resolve_dns: bool) -> None:
    try:
        lit_ip = ipaddress.ip_address(host)
    except ValueError:
        lit_ip = None

    if lit_ip is not None:
        if allow_loopback_only:
            if not lit_ip.is_loopback:
                raise ValueError("Local providers only allow loopback hosts (localhost, 127.0.0.1, ::1).")
            return
        if _is_forbidden_remote_ip(lit_ip):
            raise ValueError(f"Blocked private, loopback, or metadata IP address in base_url: {host!r}.")
        return

    if allow_loopback_only:
        if host.lower() != "localhost":
            raise ValueError("Local providers only allow localhost, 127.0.0.1, or [::1].")
        return

    if host.lower() in _LOOPBACK_HOSTS:
        raise ValueError("Remote cloud providers cannot target localhost or loopback addresses.")

    if not resolve_dns and host.lower() in _BUILTIN_REMOTE_HOSTS:
        return

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve base_url host {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No network addresses resolved for base_url host {host!r}.")
    for _fam, _st, _proto, _canon, sockaddr in infos:
        addr = ipaddress.ip_address(sockaddr[0])
        if _is_forbidden_remote_ip(addr):
            raise ValueError(f"base_url host {host!r} resolved to blocked private/loopback/metadata IP.")


def validate_provider_base_url(
    provider_id: str,
    raw_url: str,
    *,
    resolve_dns: bool = False,
) -> str:
    """Validate and normalize provider `base_url` against SSRF, credential leaks, and bad schemes."""
    spec = get_provider_spec(provider_id)
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return spec.default_base_url
    if _UNSAFE_URL_RE.search(cleaned):
        raise ValueError("base_url contains disallowed whitespace or control characters.")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if parsed.username or parsed.password:
        raise ValueError("base_url must not contain embedded user:pass credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain query parameters or fragments.")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError("base_url must include a valid hostname.")

    if spec.is_local:
        if scheme not in ("http", "https"):
            raise ValueError("Local provider base_url must use http:// or https://.")
        port = parsed.port or (443 if scheme == "https" else 80)
        _check_host_ips(host, port, allow_loopback_only=True, resolve_dns=resolve_dns)
    else:
        if scheme != "https":
            raise ValueError(f"Provider {spec.label} requires an https:// base_url.")
        canonical_default = spec.default_base_url.rstrip("/")
        if not canonical_default or cleaned.rstrip("/") != canonical_default:
            raise ValueError(
                f"Custom base_url is blocked for cloud provider {spec.label} to prevent API key exfiltration."
            )
        port = parsed.port or 443
        _check_host_ips(host, port, allow_loopback_only=False, resolve_dns=resolve_dns)

    return cleaned.rstrip("/")



def sanitize_provider_error(raw: str, *, secret: str = "") -> str:
    """Scrub secrets and bound raw provider error bodies for safe display."""
    return scrub_secrets((raw or "").strip(), secret=secret)[:320]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 3xx redirects so Authorization and x-api-key headers can never leak."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        del req, fp, headers
        raise RuntimeError(f"Provider HTTP redirect ({code} {msg}) blocked for security.")


def _open_no_redirect(req: urllib.request.Request, *, timeout: float) -> Any:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _iter_sse_events(resp: Any) -> Iterator[tuple[str, str]]:
    """Incrementally yield SSE frames from a streaming urllib response with a strict size cap."""
    event_name = ""
    data_lines: list[str] = []
    total_bytes = 0
    for raw_line in resp:
        total_bytes += len(raw_line)
        if total_bytes > _MAX_SSE_BYTES:
            raise RuntimeError("Provider SSE stream exceeded maximum size limit.")
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line:
            if data_lines:
                yield (event_name, "\n".join(data_lines))
                event_name = ""
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    if data_lines:
        yield (event_name, "\n".join(data_lines))
