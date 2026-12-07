"""Artifact preview allowlist, workspace domain stack loader, and runtime surface contract."""
from __future__ import annotations

import json
import logging
import mimetypes
import os
import re
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from importlib import metadata as importlib_metadata
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from stratum.contracts import strip_bidi_and_control
from stratum.perimeter import verify_preview_request
from stratum.prompts import _SECURITY_OVERRIDE_PATTERNS
from stratum.security import is_within as _is_within
from stratum.workspaces import is_hard_blocked_path

logger = logging.getLogger(__name__)


def _resolve_web_dir() -> Path:
    ref = importlib_resources.files("stratum").joinpath("web")
    cand = Path(str(ref))
    if cand.is_dir():
        return cand.resolve()
    return (Path(__file__).resolve().parent / "web").resolve()


def _package_version() -> str:
    from stratum import __version__ as pkg_version

    if pkg_version:
        return pkg_version
    try:
        return importlib_metadata.version("stratum-harness")
    except importlib_metadata.PackageNotFoundError:
        return "1.0.0"


WEB_DIR = _resolve_web_dir()
LENS_TO_THINKING: dict[str, str] = {"fast": "low", "balanced": "medium", "rigorous": "high"}
VALID_THINKING_LEVELS = frozenset({"minimal", "low", "medium", "high"})

STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".png": "image/png",
}

MAX_JSON_BODY_BYTES = 2 * 1024 * 1024
_RUN_ACTION_RE = re.compile(r"^/api/runs/([a-zA-Z0-9_-]+)/(approve|steer|cancel)$")
_TURN_REHOME_RE = re.compile(r"^/api/turns/(\d+)/rehome$")
_TURN_SPLIT_RE = re.compile(r"^/api/turns/(\d+)/split$")
_TURN_REMEMBER_RE = re.compile(r"^/api/turns/(\d+)/remember$")
_TURN_DIFF_RE = re.compile(r"^/api/turns/(\d+)/diff$")
_TURN_ROLLBACK_RE = re.compile(r"^/api/turns/(\d+)/rollback$")
_NODE_PIN_RE = re.compile(r"^/api/nodes/([a-zA-Z0-9_-]+)/pin$")
_NODE_PROMOTE_RE = re.compile(r"^/api/nodes/([a-zA-Z0-9_-]+)/promote$")
_THREAD_FOLDBACK_RE = re.compile(r"^/api/threads/([^/]+)/fold-back$")
_THREAD_EXPORT_RE = re.compile(r"^/api/threads/([^/]+)/export$")
_THREAD_PATCH_RE = re.compile(r"^/api/threads/([^/]+)$")

_BINARY_PREVIEW_MIMES: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}
_RICH_TEXT_MIMES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".markdown": "text/markdown; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}
PREVIEW_MIME_TYPES: dict[str, str] = {**_RICH_TEXT_MIMES, **_BINARY_PREVIEW_MIMES}
_NON_TEXT_BINARY_EXTS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".pyc", ".pyo",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".whl", ".jar", ".pdf",
    ".mp3", ".mp4", ".mov", ".avi", ".wav", ".woff", ".woff2", ".ttf", ".otf",
})
PREVIEW_CSP_HEADER = (
    "sandbox allow-scripts; default-src 'self' 'unsafe-inline' data: blob:; "
    "connect-src 'none'; form-action 'none'; frame-ancestors 'self'"
)
_PREVIEW_DENIED_DIRS = frozenset({".git", ".stratum", ".stack-harness", ".thread_state", ".ssh", ".aws", ".gnupg", ".config"})
_PREVIEW_DENIED_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".token", ".kdbx", ".sqlite", ".sqlite-wal", ".sqlite-shm")
_PREVIEW_DENIED_NAMES = frozenset({
    "credentials.json", "secrets.json", "secrets.dpapi.json", "onboarding.json",
    "id_rsa", "id_ed25519", "id_ecdsa", ".netrc", ".npmrc", ".pypirc",
})
_MAX_PREVIEW_BYTES = 10 * 1024 * 1024
_DOMAIN_STACK_CANDIDATES = ("DOMAIN_STACK.md", "RESEARCH_STACK.md", "STACK.md")
_MAX_DOMAIN_STACK_BYTES = 128 * 1024


def _normalize_preview_relpath(rel_path: str) -> str:
    clean = (rel_path or "").strip().replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def is_secret_relpath(rel_path: str) -> bool:
    """Return True if a relative workspace path matches denied credential/key/config directories or names."""
    clean = _normalize_preview_relpath(rel_path)
    if not clean or clean.startswith("/") or ".." in Path(clean).parts:
        return True
    low_parts = [p.lower() for p in Path(clean).parts]
    if any(p in _PREVIEW_DENIED_DIRS or p.startswith(".env") for p in low_parts):
        return True
    name_low = Path(clean).name.lower()
    return name_low in _PREVIEW_DENIED_NAMES or name_low.endswith(_PREVIEW_DENIED_SUFFIXES)


def is_previewable_relpath(rel_path: str) -> bool:
    """Allow any non-secret, non-opaque-binary workspace path (verified by UTF-8/magic inspection on read)."""
    clean = _normalize_preview_relpath(rel_path)
    if is_secret_relpath(clean):
        return False
    ext = Path(clean).suffix.lower()
    if ext in _NON_TEXT_BINARY_EXTS:
        return False
    return True


def _detect_safe_preview_mime(target_real: Path) -> str:
    ext = target_real.suffix.lower()
    if ext in _BINARY_PREVIEW_MIMES:
        return _BINARY_PREVIEW_MIMES[ext]
    if ext in _RICH_TEXT_MIMES:
        return _RICH_TEXT_MIMES[ext]
    if ext in _NON_TEXT_BINARY_EXTS:
        raise PermissionError("Binary archive or executable file is not previewable.")
    with target_real.open("rb") as fh:
        sample = fh.read(8192)
    if b"\x00" in sample:
        raise PermissionError("Binary file is not previewable.")
    try:
        import codecs
        codecs.getincrementaldecoder("utf-8")(errors="strict").decode(sample, final=(len(sample) < 8192))
    except UnicodeDecodeError as exc:
        raise PermissionError("Non-UTF-8 binary file is not previewable.") from exc
    guessed = mimetypes.guess_type(target_real.name)[0] or ""
    if guessed.startswith("text/"):
        return f"{guessed}; charset=utf-8"
    return "text/plain; charset=utf-8"


def build_preview_url(rel_path: str, preview_token: str) -> str:
    clean = _normalize_preview_relpath(rel_path)
    if not clean or not preview_token or not is_previewable_relpath(clean):
        return ""
    encoded = urllib.parse.quote(clean, safe="/")
    return f"/api/preview/{encoded}?pt={urllib.parse.quote(preview_token, safe='')}"


def _sanitize_domain_stack_text(raw: bytes) -> str:
    cleaned = strip_bidi_and_control(raw[:_MAX_DOMAIN_STACK_BYTES].decode("utf-8", errors="replace"))
    cleaned = cleaned.replace("\u2014", " - ")
    kept_lines: list[str] = []
    for line in cleaned.splitlines():
        if any(pat.search(line) for _name, pat in _SECURITY_OVERRIDE_PATTERNS):
            continue
        kept_lines.append(line)
    return "\n".join(kept_lines).strip()


def _load_workspace_domain_stack(workspace_root: Path) -> tuple[str, str]:
    """Auto-detect workspace root DOMAIN_STACK.md / RESEARCH_STACK.md / STACK.md safely."""
    ws_real = Path(os.path.realpath(str(workspace_root)))
    for fname in _DOMAIN_STACK_CANDIDATES:
        cand = workspace_root / fname
        if not cand.exists() or cand.is_symlink() or not cand.is_file():
            continue
        cand_real = Path(os.path.realpath(str(cand)))
        if not _is_within(cand_real, ws_real):
            continue
        try:
            raw = cand.read_bytes()
        except OSError as exc:
            logger.warning("Skipping unreadable workspace domain stack %s: %s", fname, exc)
            continue
        if not raw or b"\x00" in raw[:4096]:
            continue
        text = _sanitize_domain_stack_text(raw)
        if not text:
            continue
        hdr = (
            f"## Workspace Domain Reference (`{fname}` - Strictly Subordinate to Core Mechanics, "
            "Security Boundaries, Approvals & Offline Air-Gap)"
        )
        return fname, f"{hdr}\n{text}"
    return "", ""


def _render_runtime_surface_block(workspace_name: str, *, offline: bool) -> str:
    lines = [
        "## Runtime & User Surface Contract",
        "- **Active UI Surface:** Stratum Web UI in the user's browser (the user does not have a separate terminal open).",
        f"- **Workspace:** `{workspace_name or 'workspace'}`",
        "- **Viewing Artifacts:** Never tell the user to run local shell commands (such as `open file.html`, `python3 -m http.server`, or `cd ...`) to inspect files you created. Write viewable `.html`, `.svg`, `.md`, `.json`, or image artifacts cleanly to disk inside the workspace, do not paste raw multi-hundred-line HTML/SVG dumps into chat, and direct the user to click **Open preview** on the artifact card below your message.",
    ]
    if offline:
        lines.append(
            "- **Offline Air-Gap Active:** `web_search` and outbound network access are disabled. Rely strictly on local workspace files, direct reasoning, and sandboxed local computation."
        )
    return "\n".join(lines)


def _send_json(
    handler: BaseHTTPRequestHandler,
    status: HTTPStatus,
    payload: dict[str, Any],
    *,
    extra_headers: dict[str, str] | None = None,
) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(int(status))
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    for hk, hv in (extra_headers or {}).items():
        handler.send_header(hk, hv)
    handler.end_headers()
    handler.wfile.write(raw)


def _resolve_safe_preview_target(runtime: Any, raw_rel: str) -> tuple[Path, str]:
    decoded = urllib.parse.unquote(raw_rel or "")
    if not decoded or "\x00" in decoded or "\\" in decoded or decoded.startswith("/") or ".." in Path(decoded).parts:
        raise PermissionError("Invalid preview path.")
    norm = _normalize_preview_relpath(decoded)
    if not is_previewable_relpath(norm):
        raise PermissionError("File type or path is not allowed for artifact preview.")
    ws_real = Path(os.path.realpath(str(runtime.workspace_root)))
    raw_target = runtime.workspace_root / norm
    cur = raw_target
    while True:
        if cur.is_symlink():
            link_real = Path(os.path.realpath(str(cur)))
            if not _is_within(link_real, ws_real):
                raise PermissionError("Symlink escapes workspace jail.")
        if cur == runtime.workspace_root or cur == ws_real or cur.parent == cur:
            break
        cur = cur.parent
    target_real = Path(os.path.realpath(str(raw_target)))
    if target_real == ws_real or not _is_within(target_real, ws_real):
        raise PermissionError("Preview target escapes workspace jail.")
    if not is_previewable_relpath(target_real.relative_to(ws_real).as_posix()):
        raise PermissionError("Resolved preview target is not allowed for artifact preview.")
    blocked, reason = is_hard_blocked_path(target_real)
    if blocked:
        raise PermissionError(reason)
    for prot in (runtime.state_dir, runtime.prompt_loader.config_dir, runtime.ledger_path, runtime.scars_path):
        if _is_within(target_real, Path(os.path.realpath(str(prot)))):
            raise PermissionError("Harness state and config paths cannot be previewed.")
    if not target_real.is_file():
        raise FileNotFoundError(f"Preview file not found: {norm}")
    mime = _detect_safe_preview_mime(target_real)
    return target_real, mime


def _handle_preview_get(
    handler: BaseHTTPRequestHandler,
    runtime: Any,
    path: str,
    query: dict[str, list[str]],
) -> None:
    perim_err = verify_preview_request(handler, runtime, query)
    if perim_err is not None:
        _send_json(handler, perim_err[0], {"error": perim_err[1]})
        return
    try:
        target, mime = _resolve_safe_preview_target(runtime, path[len("/api/preview/"):])
        if target.stat().st_size > _MAX_PREVIEW_BYTES:
            _send_json(handler, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Preview file exceeds 10 MiB limit."})
            return
        data = target.read_bytes()
    except PermissionError as exc:
        _send_json(handler, HTTPStatus.FORBIDDEN, {"error": str(exc)})
        return
    except FileNotFoundError as exc:
        _send_json(handler, HTTPStatus.NOT_FOUND, {"error": str(exc)})
        return
    except OSError as exc:
        _send_json(handler, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
        return
    handler.send_response(int(HTTPStatus.OK))
    handler.send_header("Content-Type", mime)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Content-Security-Policy", PREVIEW_CSP_HEADER)
    handler.end_headers()
    handler.wfile.write(data)


_FAILED_GATE_HALTS = frozenset({
    "max_tokens", "max_steps", "circuit_breaker", "safety_rejected", "cancelled_by_user", "budget_exceeded", "error",
})


def evaluate_turn_gate(ev: dict[str, Any]) -> dict[str, Any]:
    """Compute honest SSE gate verdict for a completed chat turn."""
    reply = str(ev.get("reply_text") or "")
    has_em_dash = "\u2014" in reply
    halt_reason = str(ev.get("halt_reason") or "").strip().lower()
    is_budget_halt = halt_reason == "budget_exceeded"
    is_trunc = halt_reason == "max_tokens" or (bool(ev.get("truncated")) and not is_budget_halt)
    is_empty = not reply.strip()
    bad_halt = halt_reason in _FAILED_GATE_HALTS
    passed = not (has_em_dash or is_trunc or is_empty or bad_halt)
    checks = ["zero_em_dash", "topic_persisted", "bridge_updated"]
    reasons: list[str] = []
    if is_trunc:
        checks.append("truncated_max_tokens")
        reasons.append("Response truncated at max_tokens")
    if is_budget_halt:
        checks.append("budget_exceeded")
        reasons.append("Turn halted (budget_exceeded)")
    if is_empty:
        checks.append("empty_reply")
        reasons.append("Empty reply")
    if bad_halt and not is_trunc and not is_budget_halt:
        reasons.append(f"Turn halted ({halt_reason})")
    if has_em_dash:
        reasons.append("Em dash detected in reply")
    return {
        "passed": passed,
        "truncated_max_tokens": is_trunc,
        "checks": checks,
        "summary": "Checks passed" if passed else "; ".join(reasons),
    }
