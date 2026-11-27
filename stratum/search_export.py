"""Workspace-scoped SQLite FTS5 global search, sanitized thread export, and usage/cache history.

Security & latency invariants:
  - Search index lives inside out-of-workspace `<state_dir>/search_index.sqlite` (strictly per-workspace).
  - Incremental `(mtime_ns, size)` sync keeps warm `GET /api/search` under `<15ms`.
  - Every FTS5 query token is safely quoted and bounded (`<=200` chars, `<=12` tokens); syntax errors return `[]`.
  - Exports scrub API keys, Bearer tokens, BiDi/control chars, em dashes, and close unbalanced code fences.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from stratum.contracts import now_iso_utc, strip_bidi_and_control
from stratum.providers import PROVIDER_SPECS, infer_provider_from_model

logger = logging.getLogger(__name__)

_MAX_QUERY_CHARS = 200
_MAX_QUERY_TOKENS = 12
_TOKEN_EXTRACT_RE = re.compile(r"[A-Za-z0-9_./@-]+")
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")
_SECRET_SCRUB_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_-]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{12,}"
    r"|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|Bearer\s+[A-Za-z0-9._+/=-]{10,})"
)
_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def scrub_export_text(raw: str) -> str:
    """Scrub secret tokens and BiDi/control chars; replace em dashes ONLY outside fenced code blocks."""
    clean = strip_bidi_and_control(raw or "")
    clean = _SECRET_SCRUB_RE.sub("[REDACTED_SECRET]", clean)
    out_lines: list[str] = []
    open_char = ""
    open_len = 0
    for line in clean.splitlines(keepends=True):
        m = _FENCE_OPEN_RE.match(line)
        if m:
            run = m.group(1)
            ch, length = run[0], len(run)
            rest = line[m.end():].strip()
            if not open_char and not (ch == "`" and "`" in rest):
                open_char, open_len = ch, length
            elif open_char and ch == open_char and length >= open_len and not rest:
                open_char, open_len = "", 0
            out_lines.append(line)
            continue
        out_lines.append(line if open_char else re.sub(r"\s*\u2014\s*", " - ", line))
    return "".join(out_lines)


def _safe_markdown_body(raw: str) -> str:
    """Track backtick and tilde fence char/length so unclosed fences cannot swallow downstream Markdown."""
    text = scrub_export_text(raw).strip()
    open_char = ""
    open_len = 0
    for line in text.splitlines():
        m = _FENCE_OPEN_RE.match(line)
        if not m:
            continue
        run = m.group(1)
        ch, length = run[0], len(run)
        rest = line[m.end():].strip()
        if not open_char:
            if ch == "`" and "`" in rest:
                continue
            open_char, open_len = ch, length
        elif ch == open_char and length >= open_len and not rest:
            open_char, open_len = "", 0
    if open_char:
        text = f"{text}\n{open_char * open_len}"
    return text


def safe_export_filename(thread_id: str, title: str, ext: str) -> str:
    """Build a strict ASCII `[a-z0-9_-]` attachment filename immune to CRLF header injection."""
    clean_ext = "json" if ext == "json" else "md"
    raw = f"{title or ''}-{thread_id or 'thread'}".lower()
    slug = _SLUG_CLEAN_RE.sub("-", raw).strip("-_")[:48] or "thread"
    return f"stratum-{slug}.{clean_ext}"


def sanitize_fts5_query(raw_query: str) -> str:
    """Convert arbitrary user input into a safe, injection-proof FTS5 MATCH expression."""
    cleaned = strip_bidi_and_control(raw_query or "").strip()[:_MAX_QUERY_CHARS]
    if not cleaned:
        return ""
    tokens = _TOKEN_EXTRACT_RE.findall(cleaned)[:_MAX_QUERY_TOKENS]
    if not tokens:
        return ""
    parts: list[str] = []
    for tok in tokens:
        safe_tok = tok.replace('"', "")
        if not safe_tok:
            continue
        if len(safe_tok) >= 2:
            parts.append(f'"{safe_tok}"*')
        else:
            parts.append(f'"{safe_tok}"')
    return " ".join(parts)


class WorkspaceSearchIndex:
    """Incremental per-workspace SQLite FTS5 index over threads, topics, events, and pinned rules."""

    def __init__(self, state_dir: Path | str) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.db_path = self.state_dir / "search_index.sqlite"
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        if not self._initialized:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS index_files ("
                "file_key TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL, size INTEGER NOT NULL, "
                "thread_title TEXT NOT NULL DEFAULT '')"
            )
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(index_files)")}
            if "thread_title" not in cols:
                conn.execute("ALTER TABLE index_files ADD COLUMN thread_title TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS search_docs USING fts5("
                "doc_id UNINDEXED, file_key UNINDEXED, kind UNINDEXED, thread_id UNINDEXED, "
                "thread_title, topic_id UNINDEXED, topic_title, turn_id UNINDEXED, role UNINDEXED, "
                "timestamp UNINDEXED, title, body, tokenize='unicode61')"
            )
            conn.commit()
            self._initialized = True
        return conn

    def _collect_source_files(self, thread_store: Any) -> dict[str, tuple[int, int, Path, str, str]]:
        """Map `file_key -> (mtime_ns, size, path, thread_id, thread_title)` for active workspace."""
        sources: dict[str, tuple[int, int, Path, str, str]] = {}
        threads_meta = thread_store.list_threads()
        for meta in threads_meta:
            if meta.get("archived"):
                continue
            tid = str(meta.get("thread_id") or "")
            ttitle = str(meta.get("title") or tid)
            if not tid:
                continue
            try:
                tdir = thread_store.get_engine(tid).state_dir
            except (KeyError, ValueError, PermissionError) as exc:
                logger.debug("Skipping unreadable thread %s during search sync: %s", tid, exc)
                continue
            ev_path = tdir / "events.jsonl"
            if ev_path.is_file():
                try:
                    st = ev_path.stat()
                    sources[f"{tid}:events"] = (st.st_mtime_ns, st.st_size, ev_path, tid, ttitle)
                except OSError as exc:
                    logger.debug("Skipping stat on %s: %s", ev_path, exc)
            for sub_name in ("nodes", "topics"):
                ndir = tdir / sub_name
                if not ndir.is_dir():
                    continue
                for nfile in sorted(ndir.glob("*.json")):
                    key = f"{tid}:{sub_name}:{nfile.name}"
                    if sub_name == "topics" and f"{tid}:nodes:{nfile.name}" in sources:
                        continue
                    try:
                        st = nfile.stat()
                        sources[key] = (st.st_mtime_ns, st.st_size, nfile, tid, ttitle)
                    except OSError as exc:
                        logger.debug("Skipping stat on %s: %s", nfile, exc)
        return sources

    def _index_events_file(
        self,
        conn: sqlite3.Connection,
        file_key: str,
        path: Path,
        tid: str,
        ttitle: str,
    ) -> None:
        rows: list[tuple[Any, ...]] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            logger.debug("Unable to read %s for search indexing: %s", path, exc)
            return
        for idx, raw in enumerate(lines):
            if not raw.strip():
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError as exc:
                logger.debug("Skipping corrupt JSONL line %d in %s: %s", idx, path.name, exc)
                continue
            if not isinstance(ev, dict):
                continue
            text = str(ev.get("text") or "").strip()
            if not text:
                continue
            topic_id = str(ev.get("node_id") or ev.get("topic_id") or "general")
            topic_title = str(ev.get("node_title") or topic_id)
            turn_id = int(ev.get("turn_id") or 0)
            role = str(ev.get("role") or "")
            ts = str(ev.get("timestamp") or "")
            rows.append((
                f"{file_key}:{idx}", file_key, "event", tid, ttitle,
                topic_id, topic_title, turn_id, role, ts, topic_title, text,
            ))
        if rows:
            conn.executemany(
                "INSERT INTO search_docs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )

    def _index_node_file(
        self,
        conn: sqlite3.Connection,
        file_key: str,
        path: Path,
        tid: str,
        ttitle: str,
    ) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Skipping unreadable node %s: %s", path.name, exc)
            return
        if not isinstance(data, dict):
            return
        topic_id = str(data.get("node_id") or data.get("topic_id") or path.stem)
        topic_title = str(data.get("title") or topic_id)
        ts = str(data.get("last_active_at") or data.get("last_updated") or "")
        rows: list[tuple[Any, ...]] = []
        kws = " ".join(str(k) for k in (data.get("keywords") or [])[:20])
        ckpts = "\n".join(str(c)[:600] for c in (data.get("checkpoints") or [])[-3:])
        topic_body = f"{topic_title}\n{kws}\n{ckpts}".strip()
        if topic_body:
            rows.append((
                f"{file_key}:topic", file_key, "topic", tid, ttitle,
                topic_id, topic_title, 0, "topic", ts, topic_title, topic_body[:4000],
            ))
        for r_idx, raw_c in enumerate(data.get("pinned_constraints") or []):
            ctext = str(raw_c.get("text") if isinstance(raw_c, dict) else raw_c).strip()
            if ctext:
                turn_id = int(raw_c.get("turn_id") or 0) if isinstance(raw_c, dict) else 0
                rows.append((
                    f"{file_key}:rule:{r_idx}", file_key, "rule", tid, ttitle,
                    topic_id, topic_title, turn_id, "rule", ts, f"Rule: {topic_title}", ctext[:1000],
                ))
        for f_idx, raw_f in enumerate(data.get("pinned_facts") or []):
            ftext = str(raw_f or "").strip()
            if ftext:
                rows.append((
                    f"{file_key}:fact:{f_idx}", file_key, "rule", tid, ttitle,
                    topic_id, topic_title, 0, "rule", ts, f"Fact: {topic_title}", ftext[:1000],
                ))
        if rows:
            conn.executemany(
                "INSERT INTO search_docs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )

    def _sync_unlocked(self, conn: sqlite3.Connection, thread_store: Any) -> None:
        sources = self._collect_source_files(thread_store)
        existing = {
            str(r["file_key"]): (int(r["mtime_ns"]), int(r["size"]), str(r["thread_title"] or ""))
            for r in conn.execute("SELECT file_key, mtime_ns, size, thread_title FROM index_files")
        }
        removed = set(existing.keys()) - set(sources.keys())
        dirty = [
            fk for fk, (mt, sz, _p, _tid, tt) in sources.items()
            if existing.get(fk) != (mt, sz, tt)
        ]
        if not removed and not dirty:
            return
        for fk in removed:
            conn.execute("DELETE FROM search_docs WHERE file_key = ?", (fk,))
            conn.execute("DELETE FROM index_files WHERE file_key = ?", (fk,))
        for fk in dirty:
            mt, sz, path, tid, ttitle = sources[fk]
            conn.execute("DELETE FROM search_docs WHERE file_key = ?", (fk,))
            if fk.endswith(":events"):
                self._index_events_file(conn, fk, path, tid, ttitle)
            else:
                self._index_node_file(conn, fk, path, tid, ttitle)
            conn.execute(
                "INSERT OR REPLACE INTO index_files (file_key, mtime_ns, size, thread_title) VALUES (?, ?, ?, ?)",
                (fk, mt, sz, ttitle),
            )
        conn.commit()

    def invalidate_all(self) -> None:
        """Clear cached FTS5 search rows so forgotten or hard-redacted turns can never leak via Cmd+K."""
        with self._lock:
            if not self.db_path.is_file():
                return
            conn = self._connect()
            try:
                conn.execute("DELETE FROM search_docs")
                conn.execute("DELETE FROM index_files")
                conn.commit()
            finally:
                conn.close()

    def search(self, thread_store: Any, raw_query: str, *, limit: int = 20) -> dict[str, Any]:
        """Run a workspace-scoped FTS5 query across threads, topics, events, and pinned rules."""
        t0 = time.perf_counter()
        bounded_limit = max(1, min(50, int(limit)))
        clean_q = strip_bidi_and_control(raw_query or "").strip()[:_MAX_QUERY_CHARS]
        fts_expr = sanitize_fts5_query(clean_q)
        if not fts_expr:
            return {"query": clean_q, "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2), "total": 0, "hits": []}

        with self._lock:
            conn = self._connect()
            try:
                self._sync_unlocked(conn, thread_store)
                cur = conn.execute(
                    "SELECT kind, thread_id, thread_title, topic_id, topic_title, turn_id, role, "
                    "timestamp, title, snippet(search_docs, 11, '', '', '...', 24) AS snip, "
                    "bm25(search_docs) AS score "
                    "FROM search_docs WHERE search_docs MATCH ? "
                    "ORDER BY score ASC LIMIT ?",
                    (fts_expr, bounded_limit),
                )
                rows = cur.fetchall()
            except sqlite3.OperationalError as exc:
                logger.debug("FTS5 search rejected query %r cleanly: %s", clean_q[:60], exc)
                rows = []
            finally:
                conn.close()

        hits = [
            {
                "kind": str(r["kind"] or "event"),
                "thread_id": str(r["thread_id"] or ""),
                "thread_title": scrub_export_text(str(r["thread_title"] or "")),
                "topic_id": str(r["topic_id"] or ""),
                "topic_title": scrub_export_text(str(r["topic_title"] or "")),
                "turn_id": int(r["turn_id"] or 0),
                "role": str(r["role"] or ""),
                "timestamp": str(r["timestamp"] or ""),
                "title": scrub_export_text(str(r["title"] or "")),
                "snippet": scrub_export_text(str(r["snip"] or ""))[:240],
                "score": round(float(r["score"] or 0.0), 4),
            }
            for r in rows
        ]
        return {
            "query": clean_q,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "total": len(hits),
            "hits": hits,
        }


def build_thread_export_payload(
    thread_store: Any,
    thread_id: str,
    *,
    workspace_name: str,
    version: str,
) -> tuple[dict[str, Any], str]:
    """Build sanitized JSON export dict and thread title for `thread_id`."""
    resolved_tid = thread_store.resolve_thread_id(thread_id, allow_archived=True)
    eng = thread_store.get_engine(resolved_tid)
    meta = next((m for m in thread_store.list_threads() if m.get("thread_id") == resolved_tid), {})
    title = scrub_export_text(str(meta.get("title") or resolved_tid))

    topics_out: list[dict[str, Any]] = []
    for node in sorted(eng.nodes.values(), key=lambda n: n.last_active_at, reverse=True):
        rules = [
            scrub_export_text(str(c.text if hasattr(c, "text") else c))
            for c in getattr(node, "pinned_constraints", [])
        ]
        facts = [scrub_export_text(str(f)) for f in getattr(node, "pinned_facts", [])]
        topics_out.append({
            "topic_id": node.node_id,
            "title": scrub_export_text(node.title),
            "turn_count": int(node.turn_count),
            "status": str(node.status),
            "pinned_rules": [r for r in rules if r],
            "pinned_facts": [f for f in facts if f],
            "modified_files": list(node.modified_files),
            "last_active_at": str(node.last_active_at),
        })

    events_out: list[dict[str, Any]] = []
    for ev in eng.events:
        item: dict[str, Any] = {
            "turn_id": int(ev.turn_id),
            "timestamp": str(ev.timestamp),
            "role": str(ev.role),
            "topic_id": str(ev.node_id or ev.topic_id),
            "topic_title": scrub_export_text(str(ev.node_title or ev.node_id or ev.topic_id)),
            "text": scrub_export_text(str(ev.text)),
            "constraints": [scrub_export_text(str(c)) for c in ev.constraints],
            "turn_changes": ev.turn_changes,
        }
        if getattr(ev, "thought_text", ""):
            item["thought_text"] = scrub_export_text(str(ev.thought_text))
        if getattr(ev, "workstream_steps", None):
            item["workstream_steps"] = [
                {k: (scrub_export_text(v) if isinstance(v, str) else v) for k, v in step.items()}
                for step in ev.workstream_steps
                if isinstance(step, dict)
            ]
        if getattr(ev, "previewable_files", None):
            item["previewable_files"] = [scrub_export_text(str(p)) for p in ev.previewable_files]
        if getattr(ev, "relay_summary", None):
            item["relay_summary"] = dict(ev.relay_summary)
        if getattr(ev, "truncated", False):
            item["truncated"] = True
        events_out.append(item)

    payload = {
        "schema_version": 1,
        "exported_at": now_iso_utc(),
        "harness_version": version,
        "workspace_name": scrub_export_text(workspace_name),
        "thread": {
            "thread_id": resolved_tid,
            "title": title,
            "created_at": str(meta.get("created_at") or ""),
            "updated_at": str(meta.get("updated_at") or ""),
            "archived": bool(meta.get("archived", False)),
            "turn_count": len([e for e in events_out if e["role"] == "assistant"]),
        },
        "topics": topics_out,
        "events": events_out,
    }
    return payload, title


def render_thread_export_markdown(export_payload: dict[str, Any]) -> str:
    """Render a sanitized, portable Markdown transcript from `build_thread_export_payload()`."""
    th = export_payload["thread"]
    lines: list[str] = [
        f"# {th['title']}",
        "",
        f"- **Thread ID:** `{th['thread_id']}`",
        f"- **Workspace:** `{export_payload['workspace_name']}`",
        f"- **Exported:** {export_payload['exported_at']}",
        f"- **Topics:** {len(export_payload['topics'])} | **Messages:** {len(export_payload['events'])}",
        "",
    ]

    all_rules: list[tuple[str, str]] = []
    for top in export_payload["topics"]:
        for rule in top["pinned_rules"]:
            all_rules.append((top["title"], rule))
    if all_rules:
        lines.append("## Pinned Rules & Decisions")
        lines.append("")
        for ttitle, rule in all_rules:
            lines.append(f"- **{ttitle}:** {rule}")
        lines.append("")

    lines.append("## Conversation Timeline")
    lines.append("")
    last_topic = ""
    for ev in export_payload["events"]:
        topic_lbl = ev["topic_title"] or ev["topic_id"]
        if topic_lbl != last_topic:
            lines.append(f"### Topic: {topic_lbl}")
            lines.append("")
            last_topic = topic_lbl
        role_lbl = "User" if ev["role"] == "user" else "Assistant"
        lines.append(f"**{role_lbl}** (Turn {ev['turn_id']}, {ev['timestamp']})")
        lines.append("")
        lines.append(_safe_markdown_body(ev["text"]))
        lines.append("")
        if ev.get("thought_text"):
            lines.append(f"> **Reasoning summary:** {_safe_markdown_body(ev['thought_text'])}")
            lines.append("")
        if ev.get("workstream_steps"):
            tools_desc = ", ".join(
                f"`{s.get('name', 'tool')}`" + (f" ({s.get('target')})" if s.get("target") else "")
                for s in ev["workstream_steps"]
                if isinstance(s, dict) and s.get("kind") == "tool"
            )
            if tools_desc:
                lines.append(f"_Activity trail: {tools_desc}_")
                lines.append("")
        if ev.get("previewable_files"):
            prev_desc = ", ".join(f"`{p}`" for p in ev["previewable_files"])
            lines.append(f"_Artifacts: {prev_desc}_")
            lines.append("")
        if isinstance(ev.get("relay_summary"), dict) and ev["relay_summary"]:
            lines.append(f"_Relay stages: {len(ev['relay_summary'].get('stages', []))}_")
            lines.append("")
        if ev.get("truncated"):
            lines.append("_Note: response truncated at output token limit._")
            lines.append("")
        tc = ev.get("turn_changes")
        if isinstance(tc, dict) and int(tc.get("file_count") or 0) > 0:
            fnames = ", ".join(f"`{f.get('path')}`" for f in (tc.get("files") or [])[:12])
            lines.append(f"_Files changed: {tc['file_count']} (+{tc.get('added', 0)} / -{tc.get('removed', 0)}): {fnames}_")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _pct(num: int, den: int) -> float:
    return round((num / den) * 100.0, 1) if den > 0 else 0.0


def _collect_tier_timings(thread_store: Any) -> list[dict[str, Any]]:
    tier_acc: dict[str, dict[str, Any]] = {}
    for meta in thread_store.list_threads():
        tid = str(meta.get("thread_id") or "")
        if not tid:
            continue
        try:
            entries = thread_store.get_engine(tid).load_recent_timings(limit=500)
        except (KeyError, ValueError, PermissionError, OSError) as exc:
            logger.debug("Skipping timings for thread %s: %s", tid, exc)
            continue
        for item in entries:
            if not isinstance(item, dict):
                continue
            tier = str(item.get("execution_tier") or "work").strip().lower()
            bucket = tier_acc.setdefault(tier, {"turns": 0, "spent_usd": 0.0, "wall_ms_sum": 0.0, "in_tok": 0, "cached_tok": 0})
            bucket["turns"] += 1
            bucket["spent_usd"] += float(item.get("cost_usd") or 0.0)
            bucket["wall_ms_sum"] += float(item.get("wall_ms") or 0.0)
            bucket["in_tok"] += int(item.get("input_tokens") or 0)
            bucket["cached_tok"] += int(item.get("cached_tokens") or 0)
    out: list[dict[str, Any]] = []
    for tier in sorted(tier_acc.keys()):
        b = tier_acc[tier]
        out.append({
            "tier": tier,
            "turns": b["turns"],
            "spent_usd": round(b["spent_usd"], 6),
            "avg_wall_ms": round(b["wall_ms_sum"] / b["turns"], 1) if b["turns"] else 0.0,
            "cache_hit_pct": _pct(b["cached_tok"], b["in_tok"]),
        })
    return out


def _accumulate_usage_buckets(
    raw_entries: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]], int, int, int, float]:
    prov_acc: dict[str, dict[str, Any]] = {}
    model_acc: dict[str, dict[str, Any]] = {}
    daily_acc: dict[str, dict[str, Any]] = {}
    tot_in = tot_cached = tot_out = 0
    sum_entry_cost = 0.0
    for entry in raw_entries:
        model = str(entry.get("model") or "unknown")
        pid = infer_provider_from_model(model, str(entry.get("provider") or ""))
        in_tok = max(0, int(entry.get("input_tokens") or 0))
        cached_tok = max(0, min(in_tok, int(entry.get("cached_tokens") or 0)))
        out_tok = max(0, int(entry.get("output_tokens") or 0))
        cost = max(0.0, float(entry.get("cost_usd") or 0.0))
        day = str(entry.get("timestamp") or "")[:10] or "unknown"

        tot_in, tot_cached, tot_out = tot_in + in_tok, tot_cached + cached_tok, tot_out + out_tok
        sum_entry_cost += cost
        for bucket in (
            prov_acc.setdefault(pid, {"calls": 0, "spent": 0.0, "in": 0, "cached": 0, "out": 0}),
            model_acc.setdefault(model, {"provider": pid, "calls": 0, "spent": 0.0, "in": 0, "cached": 0, "out": 0}),
        ):
            bucket["calls"] += 1
            bucket["spent"] += cost
            bucket["in"] += in_tok
            bucket["cached"] += cached_tok
            bucket["out"] += out_tok
        db = daily_acc.setdefault(day, {"calls": 0, "spent": 0.0, "in": 0, "cached": 0})
        db["calls"], db["spent"], db["in"], db["cached"] = db["calls"] + 1, db["spent"] + cost, db["in"] + in_tok, db["cached"] + cached_tok
    return prov_acc, model_acc, daily_acc, tot_in, tot_cached, tot_out, sum_entry_cost


def aggregate_usage_history(ledger_path: Path, *, global_cap_usd: float, thread_store: Any) -> dict[str, Any]:
    """Aggregate read-only cost & cache-hit history by provider, model, execution tier, and day."""
    raw_entries: list[dict[str, Any]] = []
    total_spent = 0.0
    if ledger_path.is_file():
        try:
            data = json.loads(ledger_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                total_spent = float(data.get("total_spent_usd") or 0.0)
                if isinstance(data.get("entries"), list):
                    raw_entries = [e for e in data["entries"] if isinstance(e, dict)]
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Unable to read budget ledger %s: %s", ledger_path.name, exc)

    prov_acc, model_acc, daily_acc, tot_in, tot_cached, tot_out, sum_entry_cost = _accumulate_usage_buckets(raw_entries)
    eff_spent = round(total_spent if total_spent > 0 else sum_entry_cost, 6)
    by_provider = [
        {"provider": pid, "label": PROVIDER_SPECS[pid].label if pid in PROVIDER_SPECS else pid.title(),
         "calls": b["calls"], "spent_usd": round(b["spent"], 6), "input_tokens": b["in"],
         "cached_tokens": b["cached"], "output_tokens": b["out"], "cache_hit_pct": _pct(b["cached"], b["in"])}
        for pid, b in sorted(prov_acc.items(), key=lambda kv: -kv[1]["spent"])
    ]
    by_model = [
        {"model": m, "provider": b["provider"], "calls": b["calls"], "spent_usd": round(b["spent"], 6),
         "input_tokens": b["in"], "cached_tokens": b["cached"], "output_tokens": b["out"],
         "cache_hit_pct": _pct(b["cached"], b["in"])}
        for m, b in sorted(model_acc.items(), key=lambda kv: -kv[1]["spent"])
    ]
    daily = [
        {"date": d, "calls": b["calls"], "spent_usd": round(b["spent"], 6), "cache_hit_pct": _pct(b["cached"], b["in"])}
        for d, b in sorted(daily_acc.items())
    ]
    return {
        "total_spent_usd": eff_spent, "global_cap_usd": round(float(global_cap_usd), 2),
        "remaining_global_usd": round(max(0.0, float(global_cap_usd) - eff_spent), 6),
        "total_entries": len(raw_entries), "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached, "total_output_tokens": tot_out,
        "overall_cache_hit_pct": _pct(tot_cached, tot_in),
        "by_provider": by_provider, "by_model": by_model,
        "by_tier": _collect_tier_timings(thread_store), "daily": daily,
    }


__all__ = [
    "WorkspaceSearchIndex",
    "aggregate_usage_history",
    "build_thread_export_payload",
    "render_thread_export_markdown",
    "safe_export_filename",
    "sanitize_fts5_query",
    "scrub_export_text",
]
