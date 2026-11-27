"""Pre-Compiled Artifact Stack-Notes (`$0.00` `<2-5ms` deterministic compiler + SSRF-safe URL intake).

Compiles workspace files (Markdown, JSON, YAML, Python, JS/TS/Go, plain text), pasted documents,
and SSRF-hardened `https://` web captures into compact ~250-token structured headers with exact
section line-range maps, verbatim numerical/date invariants, canonical concepts, entity/alias edges,
and `source_sha256` drift detection.
"""
from __future__ import annotations

import ast
import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from stratum.contracts import TrustTier, now_iso_utc, strip_bidi_and_control
from stratum.media import (
    MAX_PDF_BYTES,
    attach_media_upload,
    attach_workspace_media_file,
    sniff_media_mime,
)
from stratum.memory_store import MemoryStore, normalize_key, scrub_memory_text
from stratum.providers import _NoRedirectHandler, _is_forbidden_remote_ip
from stratum.security import is_within_casefold as _is_within_real
from stratum.workspaces import ExtraMount, is_hard_blocked_path

logger = logging.getLogger(__name__)

_MAX_URL_BYTES = 2 * 1024 * 1024
_URL_TIMEOUT_S = 10.0
_MAX_FILE_BYTES = 4 * 1024 * 1024
_DETERMINISTIC_EXTS = frozenset({
    ".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".sql", ".sh", ".css", ".html",
})
_INVARIANT_CUE_RE = re.compile(
    r"(?:\$[0-9,]+(?:\.[0-9]+)?|\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?x\b|\b20\d{2}-\d{2}-\d{2}\b|"
    r"\b(?:SLA|cap|uncapped|carve-?out|indemnit|footnote|exhibit|amendment|deadline|cutoff|notice|EXIT_CODE)\b)",
    re.IGNORECASE,
)
_PRECEDENCE_RE = re.compile(r"\b(?:amendment|supersedes?|overrides?|precedence|prevails?)\b", re.IGNORECASE)
_ARCHIVE_HINT_RE = re.compile(r"(?:^|/)(?:archive|draft|old|legacy|deprecated)[_/-]", re.IGNORECASE)
_DATE_YMD_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_FORMERLY_ALIAS_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&.\- ]{2,40}?)\s*\((?:formerly|aka|f/k/a|d/b/a)\s+([A-Z][A-Za-z0-9&.\- ]{2,40}?)\)",
)
_SUBPROC_LINE_RE = re.compile(
    r"(?:subprocessor|vendor|flagged|uses)\s*[:\-]?\s*([A-Z][A-Za-z0-9&.\- ]{2,48})",
    re.IGNORECASE,
)
_DEADLINE_LINE_RE = re.compile(
    r"(?:notice|renewal|non-renewal|cutoff|deadline|due|expire[sd]?)\b.*?\b(20\d{2}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}(?:,\s*20\d{2})?)",
    re.IGNORECASE,
)
_MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+)$")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_SCRIPT_RE = re.compile(r"<(?:script|style)[^>]*>[\s\S]*?</(?:script|style)>", re.IGNORECASE)
_IMMUTABLE_EXTRAS = frozenset({
    "memory.sqlite", "memory.sqlite-wal", "memory.sqlite-shm",
    "search_index.sqlite", "search_index.sqlite-wal", "search_index.sqlite-shm",
    "secrets.json", "secrets.dpapi.json", "onboarding.json",
})

_CONCEPT_MAP: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("retry-policy", ("retry", "backoff", "jitter", "transient", "dlq", "dead-letter", "dead_letter")),
    ("database", ("postgres", "postgresql", "sqlite", "mongodb", "mongo", "wal", "sharding", "schema", "migration")),
    ("security-auth", ("oauth", "jwt", "tls", "ssrf", "sandbox", "taint", "secret", "keychain", "token")),
    ("contract-liability", ("msa", "indemnity", "liability", "carve-out", "amendment", "sla", "non-renewal", "exhibit")),
    ("subprocessor-audit", ("subprocessor", "audit", "vendor", "soc2", "compliance", "exposure")),
    ("caching-perf", ("kv-cache", "cache", "latency", "p95", "throughput", "ttft")),
    ("deployment-ops", ("cloud run", "deploy", "region", "us-central1", "us-east1", "kubernetes", "docker")),
    ("billing-cost", ("pricing", "cost", "budget", "reserved", "on-demand", "invoice", "reconcile")),
    ("ui-design", ("serif", "hairline", "typography", "css", "layout", "modal", "drawer")),
)


def infer_canonical_concepts(text: str) -> list[str]:
    """Map raw document or prompt text onto controlled canonical taxonomy tags."""
    low = (text or "").lower()
    hits: list[str] = []
    for concept, kws in _CONCEPT_MAP:
        if any(kw in low for kw in kws):
            hits.append(concept)
    return hits


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_json_sections(text: str, lines: list[str]) -> list[tuple[int, str]]:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.debug("JSON section parse skipped: %s", exc)
        return []
    if not isinstance(obj, dict):
        return []
    out: list[tuple[int, str]] = []
    for k in list(obj.keys())[:12]:
        needle = f'"{k}"'
        hit = next((idx for idx, ln in enumerate(lines, start=1) if needle in ln), None)
        if hit is not None:
            out.append((hit, f"key `{k}`"))
    return out


def _build_section_map(text: str, ext: str) -> str:
    lines = text.splitlines()
    total = len(lines)
    if total == 0:
        return "L1-L1: (empty)"
    sections: list[tuple[int, str]] = []
    if ext == ".py":
        try:
            for node in ast.parse(text).body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    kind = "class" if isinstance(node, ast.ClassDef) else "def"
                    sections.append((int(node.lineno), f"{kind} {node.name}"))
        except SyntaxError as exc:
            logger.debug("Python AST section parse skipped: %s", exc)
    elif ext in (".md", ".markdown", ".txt"):
        for idx, ln in enumerate(lines, start=1):
            m = _MD_HEADING_RE.match(ln.strip())
            if m:
                sections.append((idx, scrub_memory_text(m.group(2))[:60]))
            elif re.match(r"^(?:Section|Exhibit|Article|Appendix)\s+[A-Z0-9.]+", ln.strip(), re.IGNORECASE):
                sections.append((idx, scrub_memory_text(ln.strip())[:60]))
    elif ext == ".json":
        sections = _extract_json_sections(text, lines)

    if not sections:
        step = max(40, min(120, total // 4 or 40))
        return "\n".join(f"- L{s}-L{min(total, s + step - 1)}: Block {(s - 1) // step + 1}" for s in range(1, total + 1, step))[:1400]

    rendered: list[str] = []
    for i, (start_ln, label) in enumerate(sections[:16]):
        end_ln = (sections[i + 1][0] - 1) if (i + 1) < len(sections) else total
        rendered.append(f"- L{start_ln}-L{max(start_ln, end_ln)}: {label}")
    return "\n".join(rendered)


def _extract_entities_and_deadlines(
    text: str,
    *,
    note_id: str,
    provenance: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    entities: list[dict[str, Any]] = []
    deadlines: list[dict[str, Any]] = []
    seen_ent: set[str] = set()
    for m in _FORMERLY_ALIAS_RE.finditer(text):
        cur_name = scrub_memory_text(m.group(1))
        old_name = scrub_memory_text(m.group(2))
        nk = normalize_key(old_name)
        if nk and nk not in seen_ent:
            seen_ent.add(nk)
            entities.append({"canonical_name": old_name, "aliases": [cur_name, old_name], "entity_type": "vendor"})
    for ln in text.splitlines()[:400]:
        m_sub = _SUBPROC_LINE_RE.search(ln)
        if m_sub:
            cand = scrub_memory_text(m_sub.group(1).strip(" .,:;()"))
            nk = normalize_key(cand)
            if len(nk) >= 3 and nk not in seen_ent and len(entities) < 12:
                seen_ent.add(nk)
                entities.append({"canonical_name": cand, "aliases": [cand], "entity_type": "vendor"})
        if provenance == int(TrustTier.T2_LOCAL_WORKSPACE):
            m_dl = _DEADLINE_LINE_RE.search(ln)
            if m_dl and len(deadlines) < 5:
                deadlines.append({
                    "kind": "artifact_deadline",
                    "title": scrub_memory_text(ln.strip())[:160],
                    "owner": "contract",
                    "due_at": m_dl.group(1),
                    "source_note_id": note_id,
                    "provenance": int(TrustTier.T2_LOCAL_WORKSPACE),
                })
    return entities, deadlines


def compile_deterministic_stack_note(
    *,
    source_uri: str,
    text: str,
    title: str = "",
    provenance: int = int(TrustTier.T2_LOCAL_WORKSPACE),
    scope: str = "global",
    doc_type: str = "",
    note_id: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compile text/code/Markdown/JSON into a compact ~250-token Stack-Note at `$0.00` (`<5ms`)."""
    raw_bytes = (text or "").encode("utf-8", errors="replace")
    sha = _sha256_bytes(raw_bytes)
    nid = note_id or f"sn_{hashlib.sha256(f'{source_uri}:{sha[:16]}'.encode()).hexdigest()[:12]}"
    ext = Path(source_uri).suffix.lower() if "/" in source_uri or "." in source_uri else ".txt"
    lines = text.splitlines()

    derived_title = title.strip()
    if not derived_title:
        for ln in lines[:20]:
            m = _MD_HEADING_RE.match(ln.strip())
            if m:
                derived_title = m.group(2).strip()
                break
        if not derived_title:
            derived_title = Path(source_uri).name or source_uri[:60] or nid

    non_empty = [ln.strip() for ln in lines[:40] if ln.strip() and not ln.strip().startswith("#")]
    thesis = scrub_memory_text(" ".join(non_empty[:3]))[:360] or scrub_memory_text(derived_title)

    invariants: list[str] = []
    precedence: list[str] = []
    for idx, ln in enumerate(lines[:500], start=1):
        s = ln.strip()
        if not s:
            continue
        if _PRECEDENCE_RE.search(s) and len(precedence) < 4:
            precedence.append(f"- L{idx}: {scrub_memory_text(s)[:160]}")
        if _INVARIANT_CUE_RE.search(s) and len(invariants) < 12:
            invariants.append(f"- L{idx}: {scrub_memory_text(s)[:180]}")

    low_uri = source_uri.lower()
    low_head = "\n".join(lines[:15]).lower()
    if _ARCHIVE_HINT_RE.search(low_uri) or "status: expired" in low_head or "expired" in Path(low_uri).stem:
        doc_status = "expired" if "expired" in f"{low_uri} {low_head}" else "draft"
    elif "status: superseded" in low_head:
        doc_status = "superseded"
    elif "status: executed" in low_head:
        doc_status = "executed"
    else:
        doc_status = "effective"

    m_date = _DATE_YMD_RE.search("\n".join(lines[:30]))
    eff_date = m_date.group(1) if m_date else None
    inferred_type = doc_type or (
        "code_module" if ext in (".py", ".js", ".ts", ".tsx", ".go", ".rs")
        else ("web_capture" if source_uri.startswith("https://") else "spec")
    )
    concepts = infer_canonical_concepts(f"{derived_title}\n{thesis}\n" + "\n".join(invariants))
    sec_map = _build_section_map(text, ext)
    invariants_md = "\n".join(invariants) if invariants else "- No explicit numeric/date invariants extracted."
    precedence_md = "\n".join(precedence)
    entities, deadlines = _extract_entities_and_deadlines(text, note_id=nid, provenance=provenance)

    note = {
        "note_id": nid,
        "source_uri": source_uri,
        "source_sha256": sha,
        "doc_type": inferred_type,
        "doc_status": doc_status,
        "effective_date": eff_date,
        "valid_from": eff_date or now_iso_utc(),
        "valid_to": now_iso_utc() if doc_status in ("expired", "superseded") else None,
        "provenance": int(provenance),
        "scope": scope,
        "title": scrub_memory_text(derived_title)[:160],
        "thesis": thesis,
        "precedence_md": precedence_md,
        "invariants_md": invariants_md,
        "section_map_md": sec_map,
        "canonical_concepts": ", ".join(concepts),
        "compiled_at": now_iso_utc(),
    }
    return note, entities, deadlines


def _persist_compiled_note(
    store: MemoryStore,
    note: dict[str, Any],
    entities: list[dict[str, Any]],
    deadlines: list[dict[str, Any]],
) -> dict[str, Any]:
    saved = store.upsert_stack_note(note)
    prov = int(saved.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE)))
    nid = str(saved.get("note_id") or "")
    for ent in entities:
        eid = store.upsert_entity_and_aliases(
            canonical_name=str(ent["canonical_name"]),
            entity_type=str(ent.get("entity_type") or "vendor"),
            aliases=list(ent.get("aliases") or []),
            provenance=prov,
            source_ref=nid,
        )
        if eid:
            store.add_edge(
                src_type="stack_note", src_id=nid, rel_type="mentions",
                dst_type="entity", dst_id=eid, citation_loc=str(saved.get("source_uri") or ""),
                valid_from=str(saved.get("valid_from") or now_iso_utc()),
                valid_to=saved.get("valid_to"), provenance=prov,
            )
    for dl in deadlines:
        store.upsert_commitment(dl)
    return saved


def _resolve_safe_workspace_file(workspace_root: Path, rel_path: str, extra_mounts: tuple[ExtraMount, ...] = ()) -> tuple[str, Path]:
    cleaned = str(rel_path or "").strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or ".." in cleaned.split("/"):
        raise ValueError(f"Invalid relative workspace path: {rel_path!r}")
    ws_real = Path(os.path.realpath(str(workspace_root)))
    if cleaned.startswith("@mount/"):
        parts = cleaned.split("/", 2)
        alias = parts[1] if len(parts) > 1 else ""
        sub = parts[2] if len(parts) > 2 else ""
        mount = next((m for m in extra_mounts if m.alias == alias), None)
        if mount is None:
            raise FileNotFoundError(f"Unknown mount alias: {alias!r}")
        owning = Path(os.path.realpath(str(mount.path)))
        cand = owning / sub if sub else owning
    else:
        owning = ws_real
        cand = ws_real / cleaned
    if cand.is_symlink():
        link_real = Path(os.path.realpath(str(cand)))
        if not _is_within_real(link_real, owning):
            raise PermissionError(f"Symlink escapes workspace: {cleaned!r}")
    resolved = Path(os.path.realpath(str(cand)))
    if not _is_within_real(resolved, owning):
        raise PermissionError(f"Path escapes workspace: {cleaned!r}")
    blocked, reason = is_hard_blocked_path(resolved)
    if blocked:
        raise PermissionError(reason)
    rel_parts = [p.lower() for p in resolved.relative_to(owning).parts]
    if ".git" in rel_parts:
        raise PermissionError("Workspace .git internals cannot be attached.")
    low_name = resolved.name.lower()
    low_suffix = resolved.suffix.lower()
    _secret_names = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials.json", "secrets.json", ".npmrc", ".netrc", ".pypirc"}
    _secret_exts = {".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"}
    if low_name in _IMMUTABLE_EXTRAS or low_name in _secret_names or low_suffix in _secret_exts or low_name.startswith(".env"):
        raise PermissionError(f"Protected file cannot be attached: {resolved.name!r}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Workspace file not found: {cleaned!r}")
    norm_rel = cleaned if cleaned.startswith("@mount/") else resolved.relative_to(ws_real).as_posix()
    return norm_rel, resolved


def _read_bounded_bytes(fp: Path, max_bytes: int) -> bytes:
    with fp.open("rb") as fh:
        return fh.read(max_bytes + 1)


def attach_workspace_file(
    store: MemoryStore,
    workspace_root: Path,
    rel_path: str,
    *,
    scope: str = "global",
    extra_mounts: tuple[ExtraMount, ...] = (),
    note_id: str | None = None,
) -> dict[str, Any]:
    """Attach a workspace text/code file or verified image/PDF into a `T2` Stack-Note (`<5ms`, `$0.00`)."""
    norm_rel, fp = _resolve_safe_workspace_file(workspace_root, rel_path, extra_mounts=extra_mounts)
    raw = _read_bounded_bytes(fp, MAX_PDF_BYTES)
    if sniff_media_mime(raw) is not None:
        return attach_workspace_media_file(store, norm_rel=norm_rel, raw=raw, scope=scope, note_id=note_id)
    if len(raw) > _MAX_FILE_BYTES:
        raw = raw[:_MAX_FILE_BYTES]
    if b"\x00" in raw[:4096]:
        raise ValueError("Binary files require text extraction before Stack-Note compilation.")
    text = raw.decode("utf-8", errors="replace")
    note, entities, deadlines = compile_deterministic_stack_note(
        source_uri=norm_rel, text=text, provenance=int(TrustTier.T2_LOCAL_WORKSPACE),
        scope=scope, note_id=note_id,
    )
    return _persist_compiled_note(store, note, entities, deadlines)


def dispatch_attach_artifact(
    store: MemoryStore,
    workspace_root: Path,
    body: dict[str, Any],
    *,
    extra_mounts: tuple[ExtraMount, ...] = (),
    offline: bool = False,
) -> dict[str, Any]:
    """Dispatch `/api/memory/attach` and `/api/artifacts/attach` across refresh, file, text, url, and media."""
    if bool(body.get("ephemeral", False)):
        raise PermissionError("Attachments are disabled while Off the record.")
    refresh_id = str(body.get("refresh_note_id") or "").strip()
    if refresh_id:
        existing = store.get_note(refresh_id)
        if existing is None:
            raise KeyError(f"Document note not found: {refresh_id!r}")
        note, _stale = refresh_note_if_deterministic(store, existing, workspace_root, extra_mounts=extra_mounts)
        return note
    src_type = str(body.get("source_type") or "file").strip().lower()
    scope = str(body.get("scope") or "global").strip() or "global"
    if src_type == "file":
        return attach_workspace_file(store, workspace_root, str(body.get("path") or ""), scope=scope, extra_mounts=extra_mounts)
    if src_type == "text":
        return attach_pasted_text(store, title=str(body.get("title") or "Pasted note"), content=str(body.get("content") or ""), scope=scope)
    if src_type == "media":
        return attach_media_upload(
            store,
            filename=str(body.get("filename") or ""),
            data_b64=str(body.get("data_b64") or ""),
            mime_type=str(body.get("mime_type") or ""),
            title=str(body.get("title") or ""),
            scope=scope,
        )
    if src_type == "url":
        if offline:
            raise PermissionError("URL attachment is disabled in offline mode.")
        return attach_url(store, url=str(body.get("url") or ""), title=str(body.get("title") or ""), scope=scope)
    raise ValueError("Field 'source_type' must be 'file', 'text', 'url', or 'media'.")


def attach_pasted_text(
    store: MemoryStore,
    *,
    title: str,
    content: str,
    scope: str = "global",
) -> dict[str, Any]:
    """Attach and compile human-pasted text into a `T1` Stack-Note persisted in `state_dir/artifacts/`."""
    clean_body = (content or "").strip()
    if not clean_body:
        raise ValueError("Pasted document content must not be empty.")
    if len(clean_body.encode("utf-8")) > _MAX_FILE_BYTES:
        raise ValueError("Pasted document exceeds 4 MB size limit.")
    clean_title = scrub_memory_text(title or "Pasted note")[:120] or "Pasted note"
    nid = f"sn_{uuid.uuid4().hex[:12]}"
    store.artifacts_dir.mkdir(parents=True, exist_ok=True)
    art_path = store.artifacts_dir / f"{nid}.txt"
    tmp = art_path.with_name(f".{art_path.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, clean_body.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, art_path)
    note, entities, deadlines = compile_deterministic_stack_note(
        source_uri=f"artifact:{nid}", text=clean_body, title=clean_title,
        provenance=int(TrustTier.T1_HUMAN_DIRECT), scope=scope, doc_type="spec", note_id=nid,
    )
    return _persist_compiled_note(store, note, entities, deadlines)


def validate_attachment_url(raw_url: str) -> str:
    """Validate an `https://`-only attachment URL against SSRF, CGNAT, loopback, and credential leaks."""
    cleaned = strip_bidi_and_control(raw_url or "").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Attachment URL must be a valid https:// URL with no whitespace.")
    parsed = urllib.parse.urlsplit(cleaned)
    if (parsed.scheme or "").lower() != "https":
        raise ValueError("URL attachments require https://.")
    if parsed.username or parsed.password:
        raise ValueError("Attachment URL must not contain embedded user:pass credentials.")
    host = (parsed.hostname or "").strip()
    if not host or host.lower() in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("Attachment URL cannot target localhost or loopback addresses.")
    try:
        lit = ipaddress.ip_address(host)
    except ValueError:
        lit = None
    if lit is not None:
        if _is_forbidden_remote_ip(lit):
            raise ValueError(f"Blocked non-global IP address in URL: {host!r}.")
        return cleaned
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Unable to resolve URL host {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No addresses resolved for URL host {host!r}.")
    for _f, _s, _p, _c, sockaddr in infos:
        if _is_forbidden_remote_ip(ipaddress.ip_address(sockaddr[0])):
            raise ValueError(f"URL host {host!r} resolved to blocked private/CGNAT/metadata IP.")
    return cleaned


def attach_url(store: MemoryStore, *, url: str, title: str = "", scope: str = "global") -> dict[str, Any]:
    """Fetch an SSRF-verified `https://` page (`<=2MB`, no redirects) and compile an isolated `T3` Stack-Note."""
    safe_url = validate_attachment_url(url)
    req = urllib.request.Request(safe_url, method="GET", headers={"User-Agent": "stratum/1.0"})
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=_URL_TIMEOUT_S) as resp:
            raw = resp.read(_MAX_URL_BYTES + 1)
    except (urllib.error.URLError, OSError, RuntimeError) as exc:
        raise RuntimeError(f"Failed fetching URL attachment: {scrub_memory_text(str(exc))[:240]}") from None
    if len(raw) > _MAX_URL_BYTES:
        raise ValueError("URL response exceeded 2 MB attachment limit.")
    if b"\x00" in raw[:4096]:
        raise ValueError("Binary URL responses are not supported for Stack-Note attachment.")
    decoded = raw.decode("utf-8", errors="replace")
    plain = html.unescape(_HTML_TAG_RE.sub(" ", _HTML_SCRIPT_RE.sub(" ", decoded)))
    plain = re.sub(r"[ \t]+", " ", plain)
    plain = re.sub(r"\n{3,}", "\n\n", plain).strip()
    nid = f"sn_{uuid.uuid4().hex[:12]}"
    store.web_captures_dir.mkdir(parents=True, exist_ok=True)
    cap_path = store.web_captures_dir / f"{nid}.txt"
    tmp = cap_path.with_name(f".{cap_path.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, plain.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, cap_path)
    note, entities, _deadlines = compile_deterministic_stack_note(
        source_uri=safe_url, text=plain, title=title or safe_url[:60],
        provenance=int(TrustTier.T3_EXTERNAL_UNTRUSTED), scope=scope, doc_type="web_capture", note_id=nid,
    )
    return _persist_compiled_note(store, note, entities, [])


def is_note_stale_on_disk(note: dict[str, Any], workspace_root: Path, extra_mounts: tuple[ExtraMount, ...] = ()) -> bool:
    """Return True if a workspace-backed Stack-Note's live disk `sha256` differs from `source_sha256`."""
    uri = str(note.get("source_uri") or "")
    saved_sha = str(note.get("source_sha256") or "")
    if not uri or not saved_sha or uri.startswith(("https://", "http://", "artifact:", "thread:", "media:")):
        return False
    try:
        _rel, fp = _resolve_safe_workspace_file(workspace_root, uri, extra_mounts=extra_mounts)
        limit = MAX_PDF_BYTES if str(note.get("doc_type") or "") in ("image", "pdf") else _MAX_FILE_BYTES
        with fp.open("rb") as fh:
            cur_sha = _sha256_bytes(fh.read(limit))
        return cur_sha != saved_sha
    except (OSError, ValueError, PermissionError, FileNotFoundError) as exc:
        logger.debug("Freshness check skipped for %s: %s", uri, exc)
        return False


def refresh_note_if_deterministic(
    store: MemoryStore,
    note: dict[str, Any],
    workspace_root: Path,
    *,
    extra_mounts: tuple[ExtraMount, ...] = (),
) -> tuple[dict[str, Any], bool]:
    """Synchronously recompile deterministic workspace Stack-Notes on disk drift (`<2ms`, `$0.00`)."""
    uri = str(note.get("source_uri") or "")
    if not is_note_stale_on_disk(note, workspace_root, extra_mounts=extra_mounts):
        return note, False
    ext = Path(uri).suffix.lower()
    if ext not in _DETERMINISTIC_EXTS:
        return note, True
    try:
        refreshed = attach_workspace_file(
            store, workspace_root, uri, scope=str(note.get("scope") or "global"),
            extra_mounts=extra_mounts, note_id=str(note.get("note_id") or ""),
        )
        return refreshed, False
    except (OSError, ValueError, PermissionError, FileNotFoundError) as exc:
        logger.debug("Sync refresh failed for %s: %s", uri, exc)
        return note, True


def read_note_artifact_lines(
    store: MemoryStore,
    note: dict[str, Any],
    workspace_root: Path,
    *,
    start_line: int = 1,
    end_line: int = 150,
    extra_mounts: tuple[ExtraMount, ...] = (),
) -> tuple[str, bool]:
    """Read a bounded 1-indexed line range for a Stack-Note from workspace, `artifacts/`, or `web_captures/`."""
    uri = str(note.get("source_uri") or "")
    nid = str(note.get("note_id") or "")
    if str(note.get("doc_type") or "") in ("image", "pdf") or uri.startswith("media:"):
        raise ValueError("Media attachments (images/PDFs) are inspected visually on Step 0 and do not support line-range text reads.")
    s_ln = max(1, int(start_line))
    e_ln = min(s_ln + 399, max(s_ln, int(end_line)))
    stale = False
    if uri.startswith("https://") or uri.startswith("artifact:"):
        if not re.fullmatch(r"sn_[a-z0-9_-]{2,48}", nid):
            raise PermissionError(f"Invalid note_id format: {nid!r}")
        base_dir = store.web_captures_dir if uri.startswith("https://") else store.artifacts_dir
        fp = base_dir / f"{nid}.txt"
        if fp.is_symlink():
            raise PermissionError(f"Refusing symlink artifact backing file: {nid!r}")
        base_real = Path(os.path.realpath(str(base_dir)))
        fp_real = Path(os.path.realpath(str(fp)))
        if not _is_within_real(fp_real, base_real):
            raise PermissionError(f"Artifact path escapes state directory: {nid!r}")
    else:
        _rel, fp = _resolve_safe_workspace_file(workspace_root, uri, extra_mounts=extra_mounts)
        stale = is_note_stale_on_disk(note, workspace_root, extra_mounts=extra_mounts)
    if not fp.is_file():
        raise FileNotFoundError(f"Backing artifact file not found for note {nid!r}.")
    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
    sliced = lines[s_ln - 1 : e_ln]
    body = "\n".join(f"{s_ln + i}: {ln}" for i, ln in enumerate(sliced))
    header = f"Artifact `{note.get('title') or nid}` ({uri}) L{s_ln}-L{min(e_ln, len(lines))} of {len(lines)}"
    if stale:
        header += " [STALE_ON_DISK: file changed since Stack-Note compile]"
    return f"{header}\n{body}", stale


__all__ = [
    "attach_pasted_text",
    "attach_url",
    "attach_workspace_file",
    "compile_deterministic_stack_note",
    "dispatch_attach_artifact",
    "infer_canonical_concepts",
    "is_note_stale_on_disk",
    "read_note_artifact_lines",
    "refresh_note_if_deterministic",
    "validate_attachment_url",
]
