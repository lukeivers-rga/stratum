"""Single Security & Boundary Choke Point (leaf module, stdlib-only).

Centralizes:
  - Case-aware path containment (`is_within`, `is_within_casefold`) and symlink-safe path jailing (`resolve_jailed_path`).
  - BiDi / invisible control-character stripping (`strip_bidi_and_control`) and secret scrubbing (`scrub_secrets`).
  - Codex-style OS Sandbox Denial Classifier (`classify_sandbox_denial`) returning typed boundary receipts
    instead of cryptic `EPERM` stderr so models stop retry-looping and Approval Cards explain the exact block.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_BIDI_AND_INVISIBLE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
_CTRL_NON_NEWLINE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")

SECRET_SCRUB_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_-]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{12,}"
    r"|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|Bearer\s+[A-Za-z0-9._+/=-]{10,})"
)

IMMUTABLE_HARNESS_DIRS = frozenset({".git", ".stratum", ".stack-harness", ".thread_state"})

SUBPROCESS_SCRUB_ENV_EXACT = frozenset({
    "GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY",
    "GITHUB_TOKEN", "GH_TOKEN", "STRATUM_CONFIG_DIR", "STRATUM_STATE_DIR",
    "STACK_HARNESS_CONFIG_DIR", "STACK_HARNESS_STATE_DIR",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS", "NPM_TOKEN", "PYPI_API_TOKEN", "TWINE_PASSWORD",
    "DOCKER_PASSWORD", "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
})

SUBPROCESS_SCRUB_ENV_PREFIXES = ("AWS_", "GOOGLE_", "AZURE_", "GCP_", "STRATUM_", "STACK_HARNESS_")
SUBPROCESS_SCRUB_ENV_TOKENS = ("API_KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL")


def scrubbed_subprocess_env(
    extra: dict[str, str] | None = None,
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return a clean copy of `os.environ` (or `base_env`) stripped of credentials, harness dirs, and loader hijack vars."""
    source = os.environ if base_env is None else base_env
    out: dict[str, str] = {}
    for k, v in source.items():
        ku = k.upper()
        if ku in SUBPROCESS_SCRUB_ENV_EXACT or ku.startswith(SUBPROCESS_SCRUB_ENV_PREFIXES):
            continue
        if any(tok in ku for tok in SUBPROCESS_SCRUB_ENV_TOKENS):
            continue
        out[k] = v
    if extra:
        out.update(extra)
    return out


def has_bidi_or_invisible(text: str) -> bool:
    """Return True if `text` contains Unicode BiDi override or invisible control characters."""
    return bool(_BIDI_AND_INVISIBLE_RE.search(text or ""))

# Exit codes that indicate ordinary shell usage/missing binary errors, NOT OS sandbox denials.
_QUICK_REJECT_EXIT_CODES = frozenset({0, 2, 126, 127})
_SIGSYS_EXIT_CODES = frozenset({128 + 31, 128 + 12})  # Linux x86_64/arm64 & macOS SIGSYS

_FS_DENIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"operation\s+not\s+permitted", re.IGNORECASE),
    re.compile(r"read-only\s+file\s+system", re.IGNORECASE),
    re.compile(r"sandbox(?:-exec)?\s*:.*deny", re.IGNORECASE),
    re.compile(r"permission\s+denied", re.IGNORECASE),
    re.compile(r"\blandlock\b", re.IGNORECASE),
)
_NET_DENIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"network\s+is\s+unreachable", re.IGNORECASE),
    re.compile(r"temporary\s+failure\s+in\s+name\s+resolution", re.IGNORECASE),
    re.compile(r"nodename\s+nor\s+servname\s+provided", re.IGNORECASE),
    re.compile(r"could\s+not\s+resolve\s+host", re.IGNORECASE),
    re.compile(r"errno\s+1\].*(?:socket|connect)", re.IGNORECASE),
)
_DENIED_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"['\"]((?:/|~/)[^'\"\n]{2,180})['\"]"),
    re.compile(r"(?:open|stat|access|write|read|unlink|mkdir|chmod|rename)\s+((?:/|~/)[^\s:;,'\"]{2,180})", re.IGNORECASE),
    re.compile(r"((?:/|~/)[^\s:;,'\"]{2,180})\s*:\s*(?:Operation not permitted|Permission denied|Read-only file system)", re.IGNORECASE),
)


def norm_case_path(path: Path | str) -> str:
    """Canonical realpath normalized for macOS/Windows case-insensitivity."""
    raw = os.path.realpath(str(path))
    return raw.lower() if (os.name == "nt" or (hasattr(os, "uname") and os.uname().sysname == "Darwin")) else raw


def is_within(child: Path | str, parent: Path | str) -> bool:
    """Return True if `child` equals `parent` or resides inside `parent` (canonical, case-aware)."""
    c = norm_case_path(child)
    p = norm_case_path(parent)
    if p in ("/", "\\"):
        return True
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


is_within_casefold = is_within


def check_symlink_ancestors(
    raw_target: Path,
    resolved: Path,
    owning_root: Path,
    *,
    reject_hardlink: bool = False,
) -> None:
    """Verify no symlink ancestor escapes `owning_root` (and optionally reject hardlinked targets)."""
    root_real = Path(os.path.realpath(str(owning_root)))
    cur = raw_target
    while True:
        if cur.exists() or cur.is_symlink():
            if os.path.islink(cur):
                link_real = Path(os.path.realpath(str(cur)))
                if not is_within(link_real, root_real):
                    raise PermissionError(f"Symlink `{raw_target.name}` escapes allowed root.")
            if reject_hardlink and cur == raw_target and os.path.isfile(cur):
                st = os.lstat(cur)
                if st.st_nlink > 1:
                    raise PermissionError(f"Hardlinked target `{raw_target.name}` (st_nlink={st.st_nlink}) is blocked.")
        if cur == root_real or cur == owning_root or cur.parent == cur:
            break
        cur = cur.parent
    if not is_within(resolved, root_real):
        raise PermissionError("Canonical target escapes allowed root.")


def resolve_jailed_path(
    root: Path | str,
    rel_or_abs: str,
    *,
    allow_missing: bool = True,
    reject_escaping_symlinks: bool = True,
    extra_roots: tuple[Path | str, ...] = (),
) -> Path:
    """Resolve `rel_or_abs` strictly within `root` (or `extra_roots`) without symlink escapes."""
    raw_s = (rel_or_abs or ".").strip() or "."
    if "\x00" in raw_s:
        raise PermissionError("Path contains NUL byte.")
    ws_real = Path(os.path.realpath(str(root)))
    roots = (ws_real, *(Path(os.path.realpath(str(r))) for r in extra_roots))
    cand = Path(raw_s).expanduser()
    raw_target = cand if cand.is_absolute() else (Path(root) / cand)
    resolved = Path(os.path.realpath(str(raw_target)))
    owning = next((r for r in roots if is_within(resolved, r)), None)
    if owning is None:
        raise PermissionError(f"Path escapes workspace jail: {rel_or_abs!r}")
    if reject_escaping_symlinks:
        check_symlink_ancestors(raw_target, resolved, owning)
    if not allow_missing and not resolved.exists():
        raise FileNotFoundError(f"Path not found: {rel_or_abs}")
    return resolved


def strip_bidi_and_control(text: str, *, keep_newlines: bool = True) -> str:
    """Remove Unicode BiDi override/invisible characters and dangerous ASCII control bytes."""
    cleaned = _BIDI_AND_INVISIBLE_RE.sub("", text or "")
    rx = _CTRL_NON_NEWLINE_RE if keep_newlines else _CTRL_ALL_RE
    return rx.sub("", cleaned)


strip_bidi_and_controls = strip_bidi_and_control


def scrub_secrets(text: str, *, secret: str = "") -> str:
    """Redact API keys, bearer tokens, and an optional explicit secret string from logs/errors."""
    out = text or ""
    if secret and len(secret) >= 4:
        out = out.replace(secret, "[REDACTED]")
    return SECRET_SCRUB_RE.sub("[REDACTED_SECRET]", out)


@dataclass(frozen=True)
class SandboxDenial:
    """Typed OS sandbox boundary denial extracted from non-zero sandboxed subprocess output."""

    kind: str  # "filesystem" | "network" | "seccomp"
    sandbox_mode: str
    exit_code: int
    denied_path: str = ""
    summary: str = ""

    def format_header(self) -> str:
        loc = f" path={self.denied_path!r}" if self.denied_path else ""
        return f"SANDBOX_BOUNDARY_DENIED (kind={self.kind}, sandbox={self.sandbox_mode}{loc}): {self.summary}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "sandbox_mode": self.sandbox_mode,
            "exit_code": self.exit_code,
            "denied_path": self.denied_path,
            "summary": self.summary,
        }


def _extract_denied_path(text: str) -> str:
    for pat in _DENIED_PATH_PATTERNS:
        m = pat.search(text)
        if m:
            return strip_bidi_and_control(m.group(1), keep_newlines=False)[:180]
    return ""


def classify_sandbox_denial(
    exit_code: int,
    stderr: str = "",
    stdout: str = "",
    *,
    sandbox_mode: str = "app_only",
) -> SandboxDenial | None:
    """Classify non-zero sandboxed exits into typed Seatbelt/bwrap/seccomp/network denials."""
    if sandbox_mode == "app_only" or exit_code in _QUICK_REJECT_EXIT_CODES:
        return None
    combined = f"{stderr or ''}\n{stdout or ''}"
    if exit_code in _SIGSYS_EXIT_CODES or "seccomp" in combined.lower():
        return SandboxDenial(
            kind="seccomp",
            sandbox_mode=sandbox_mode,
            exit_code=exit_code,
            summary="Blocked syscall by OS sandbox seccomp policy. Do not blindly retry.",
        )
    if any(p.search(combined) for p in _NET_DENIAL_PATTERNS):
        return SandboxDenial(
            kind="network",
            sandbox_mode=sandbox_mode,
            exit_code=exit_code,
            summary="Outbound network access is disabled inside the active OS sandbox.",
        )
    if any(p.search(combined) for p in _FS_DENIAL_PATTERNS):
        denied_path = _extract_denied_path(combined)
        msg = (
            f"Blocked filesystem access to `{denied_path}` by OS sandbox."
            if denied_path
            else "Blocked filesystem access outside allowed workspace bounds by OS sandbox."
        )
        return SandboxDenial(
            kind="filesystem",
            sandbox_mode=sandbox_mode,
            exit_code=exit_code,
            denied_path=denied_path,
            summary=msg,
        )
    return None


__all__ = [
    "IMMUTABLE_HARNESS_DIRS",
    "SUBPROCESS_SCRUB_ENV_EXACT",
    "SUBPROCESS_SCRUB_ENV_PREFIXES",
    "SUBPROCESS_SCRUB_ENV_TOKENS",
    "SandboxDenial",
    "check_symlink_ancestors",
    "classify_sandbox_denial",
    "has_bidi_or_invisible",
    "is_within",
    "is_within_casefold",
    "norm_case_path",
    "resolve_jailed_path",
    "scrub_secrets",
    "scrubbed_subprocess_env",
    "strip_bidi_and_control",
    "strip_bidi_and_controls",
]
