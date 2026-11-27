"""Workspace-wide bi-temporal SQLite WAL + Porter FTS5 memory store (`state_dir/memory.sqlite`)."""
from __future__ import annotations

import collections
import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from stratum.contracts import TrustTier, now_iso_utc
from stratum.memory_mutations import _MemoryMutationsMixin
from stratum.memory_schema import (
    _SCHEMA_SQL,
    _SCHEMA_VERSION,
    _chmod_0600_quiet,
    _clamp_prov,
    fact_hash_for,
    normalize_key,
    sanitize_porter_fts5_query,
    scrub_memory_text,
)

logger = logging.getLogger(__name__)


class MemoryStore(_MemoryMutationsMixin):
    """Thread-safe, WAL-mode workspace memory store with 5-wall anti-laundering enforcement."""

    def __init__(self, state_dir: Path | str) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.db_path = self.state_dir / "memory.sqlite"
        self.web_captures_dir = self.state_dir / "web_captures"
        self.artifacts_dir = self.state_dir / "artifacts"
        self._write_lock = threading.Lock()
        self._ring_lock = threading.Lock()
        self._ro_local = threading.local()
        self._ro_conns: list[sqlite3.Connection] = []
        self._recent_t1: collections.deque[dict[str, Any]] = collections.deque(maxlen=5)
        self._init_db()

    def _init_db(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self._write_lock:
            conn = self._open_rw()
            try:
                conn.executescript(_SCHEMA_SQL)
                conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                conn.commit()
            finally:
                conn.close()
            _chmod_0600_quiet(self.db_path)

    def _open_rw(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 2000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def ro_conn(self) -> sqlite3.Connection:
        """Return thread-local read-only SQLite connection (`PRAGMA query_only = ON`)."""
        conn: sqlite3.Connection | None = getattr(self._ro_local, "conn", None)
        if conn is not None:
            return conn
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA busy_timeout = 2000")
        self._ro_local.conn = conn
        with self._ring_lock:
            self._ro_conns.append(conn)
        return conn

    def close(self) -> None:
        """Close all thread-local read-only connections cleanly."""
        with self._ring_lock:
            conns = list(self._ro_conns)
            self._ro_conns.clear()
        for c in conns:
            try:
                c.close()
            except sqlite3.Error as exc:
                logger.debug("Error closing memory RO connection: %s", exc)
        if hasattr(self._ro_local, "conn"):
            delattr(self._ro_local, "conn")

    # -- Scoped recent_unconsolidated_t1 ring buffer (TTL=120s) --

    def record_recent_t1(
        self,
        *,
        thread_id: str,
        turn_id: int,
        node_id: str,
        domain_scope: str,
        text: str,
    ) -> None:
        clean = scrub_memory_text(text)[:600]
        if len(clean) < 12:
            return
        with self._ring_lock:
            self._recent_t1.append({
                "thread_id": str(thread_id),
                "turn_id": int(turn_id),
                "node_id": str(node_id),
                "domain_scope": str(domain_scope or "general"),
                "text": clean,
                "tokens": set(re.findall(r"[a-z0-9]{3,}", clean.lower())),
                "recorded_at": now_iso_utc(),
                "mono_ts": time.monotonic(),
            })

    def get_recent_t1(
        self,
        *,
        thread_id: str,
        node_id: str,
        domain_scope: str,
        query_text: str,
        lineage_ids: set[str] | tuple[str, ...] = (),
        ttl_s: float = 120.0,
    ) -> list[dict[str, Any]]:
        now_m = time.monotonic()
        q_tokens = set(re.findall(r"[a-z0-9]{3,}", (query_text or "").lower()))
        lin = set(lineage_ids) | {node_id}
        out: list[dict[str, Any]] = []
        with self._ring_lock:
            for rec in list(self._recent_t1):
                if (now_m - float(rec["mono_ts"])) > ttl_s:
                    continue
                same_lineage = (rec["thread_id"] == thread_id) and (rec["node_id"] in lin)
                compat_domain = (
                    rec["domain_scope"] == domain_scope
                    or rec["domain_scope"] == "general"
                    or domain_scope == "general"
                )
                has_overlap = bool(q_tokens and (q_tokens & rec["tokens"]))
                if same_lineage or (compat_domain and has_overlap):
                    out.append({
                        "thread_id": rec["thread_id"],
                        "turn_id": rec["turn_id"],
                        "node_id": rec["node_id"],
                        "text": rec["text"],
                        "recorded_at": rec["recorded_at"],
                    })
        return out

    def purge_recent_t1(
        self,
        *,
        thread_id: str | None = None,
        turn_id: int | None = None,
        terms: list[str] | tuple[str, ...] = (),
    ) -> int:
        norm_terms = [t.lower().strip() for t in terms if len(t.strip()) >= 3]
        removed = 0
        with self._ring_lock:
            kept: list[dict[str, Any]] = []
            for rec in self._recent_t1:
                hit_turn = (
                    thread_id is not None
                    and turn_id is not None
                    and rec["thread_id"] == thread_id
                    and rec["turn_id"] == int(turn_id)
                )
                hit_term = any(t in rec["text"].lower() for t in norm_terms)
                if hit_turn or hit_term:
                    removed += 1
                else:
                    kept.append(rec)
            self._recent_t1 = collections.deque(kept, maxlen=5)
        return removed

    # -- Tombstone & Anti-Zombie Barrier --

    def _is_tombstoned_conn(
        self,
        conn: sqlite3.Connection,
        *,
        thread_id: str = "",
        turn_id: int = 0,
        fhash: str = "",
        text: str = "",
        note_id: str = "",
        recorded_at: str = "",
    ) -> bool:
        if thread_id and turn_id and fhash:
            row = conn.execute(
                "SELECT 1 FROM forget_tombstones "
                "WHERE kind = 'turn_fact' AND source_thread_id = ? AND source_turn_id = ? AND fact_hash = ? LIMIT 1",
                (thread_id, int(turn_id), fhash),
            ).fetchone()
            if row is not None:
                return True
        if note_id:
            row = conn.execute(
                "SELECT 1 FROM forget_tombstones WHERE kind = 'note_id' AND target_ref = ? LIMIT 1",
                (note_id,),
            ).fetchone()
            if row is not None:
                return True
        rec_ts = recorded_at or now_iso_utc()
        low_text = normalize_key(text)
        rows = conn.execute(
            "SELECT normalized_terms, created_at FROM forget_tombstones WHERE kind IN ('entity', 'topic')"
        ).fetchall()
        for r in rows:
            if rec_ts > str(r["created_at"] or ""):
                continue
            try:
                terms = json.loads(str(r["normalized_terms"] or "[]"))
            except json.JSONDecodeError as exc:
                logger.debug("Ignoring malformed tombstone terms JSON: %s", exc)
                terms = []
            for term in terms:
                nt = normalize_key(str(term))
                if len(nt) >= 3 and nt in low_text:
                    return True
        return False

    def is_tombstoned(
        self,
        *,
        thread_id: str = "",
        turn_id: int = 0,
        fhash: str = "",
        text: str = "",
        note_id: str = "",
        recorded_at: str = "",
    ) -> bool:
        return self._is_tombstoned_conn(
            self.ro_conn(),
            thread_id=thread_id,
            turn_id=turn_id,
            fhash=fhash,
            text=text,
            note_id=note_id,
            recorded_at=recorded_at,
        )

    # -- FTS Sync Helpers --

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        record_id: str,
        record_table: str,
        scope: str,
        provenance: int,
        title: str,
        canonical_concepts: str,
        entities_text: str,
        body: str,
    ) -> None:
        conn.execute("DELETE FROM memory_fts WHERE record_id = ? AND record_table = ?", (record_id, record_table))
        conn.execute(
            "INSERT INTO memory_fts (record_id, record_table, scope, provenance, title, canonical_concepts, entities_text, body) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (record_id, record_table, scope, int(provenance), title, canonical_concepts, entities_text, body),
        )

    def _delete_fts(self, conn: sqlite3.Connection, record_id: str, record_table: str) -> None:
        conn.execute("DELETE FROM memory_fts WHERE record_id = ? AND record_table = ?", (record_id, record_table))

    # -- Core CRUD with 5-Wall Anti-Laundering Enforcement --

    def upsert_stack_note(self, note: dict[str, Any]) -> dict[str, Any]:
        """Insert or update a pre-compiled Stack-Note and sync FTS5, superseding older drafts."""
        note_id = str(note.get("note_id") or f"sn_{uuid.uuid4().hex[:10]}")
        now_ts = str(note.get("compiled_at") or now_iso_utc())
        prov = _clamp_prov(note.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE)))
        doc_status = str(note.get("doc_status") or "effective")
        source_uri = str(note.get("source_uri") or "")
        title = scrub_memory_text(str(note.get("title") or source_uri or note_id))[:180]
        thesis = scrub_memory_text(str(note.get("thesis") or ""))[:800]
        precedence_md = scrub_memory_text(str(note.get("precedence_md") or ""))[:600]
        invariants_md = scrub_memory_text(str(note.get("invariants_md") or ""))[:2400]
        section_map_md = scrub_memory_text(str(note.get("section_map_md") or ""))[:1600]
        concepts = scrub_memory_text(str(note.get("canonical_concepts") or ""))[:600]
        scope = str(note.get("scope") or "global")
        valid_from = str(note.get("valid_from") or note.get("effective_date") or now_ts)
        valid_to = note.get("valid_to")
        superseded_by = note.get("superseded_by")
        token_est = int(note.get("token_est") or max(40, (len(thesis) + len(invariants_md) + len(section_map_md)) // 4))

        with self._write_lock:
            conn = self._open_rw()
            try:
                if doc_status in ("effective", "executed") and source_uri:
                    conn.execute(
                        "UPDATE stack_notes SET doc_status = 'superseded', valid_to = ?, superseded_by = ? "
                        "WHERE source_uri = ? AND note_id != ? AND valid_to IS NULL",
                        (now_ts, note_id, source_uri, note_id),
                    )
                conn.execute(
                    "INSERT OR REPLACE INTO stack_notes ("
                    "note_id, source_uri, source_sha256, doc_type, doc_status, effective_date, valid_from, valid_to, "
                    "superseded_by, provenance, scope, title, thesis, precedence_md, invariants_md, section_map_md, "
                    "canonical_concepts, token_est, compiled_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        note_id, source_uri, str(note.get("source_sha256") or ""), str(note.get("doc_type") or "spec"),
                        doc_status, note.get("effective_date"), valid_from, valid_to, superseded_by,
                        prov, scope, title, thesis, precedence_md, invariants_md, section_map_md, concepts, token_est, now_ts,
                    ),
                )
                if doc_status not in ("superseded", "expired", "archived") and valid_to is None:
                    self._upsert_fts(
                        conn, record_id=note_id, record_table="stack_notes", scope=scope, provenance=prov,
                        title=title, canonical_concepts=concepts, entities_text=source_uri,
                        body=f"{thesis}\n{precedence_md}\n{invariants_md}\n{section_map_md}",
                    )
                else:
                    self._delete_fts(conn, note_id, "stack_notes")
                conn.commit()
                row = conn.execute("SELECT * FROM stack_notes WHERE note_id = ?", (note_id,)).fetchone()
                return dict(row) if row is not None else {}
            finally:
                conn.close()

    def _enforce_item_walls(
        self,
        conn: sqlite3.Connection,
        *,
        memory_id: str,
        kind: str,
        subject_key: str,
        prov: int,
        status: str,
        now_ts: str,
        supersede_subject: bool,
    ) -> str:
        # Wall 2: Zero-LLM Rule Minting from >= T2
        if kind == "constraint" and prov >= int(TrustTier.T2_LOCAL_WORKSPACE) and status == "active":
            return "quarantined_untrusted"
        if not supersede_subject or not subject_key or status != "active":
            return status
        # Wall 3: Supersession Hierarchy (T2/T3 NEVER supersedes T1!)
        existing = conn.execute(
            "SELECT memory_id, provenance FROM memory_items "
            "WHERE subject_key = ? AND status = 'active' AND valid_to IS NULL AND memory_id != ?",
            (subject_key, memory_id),
        ).fetchall()
        has_higher_t1 = any(int(r["provenance"]) <= int(TrustTier.T1_HUMAN_DIRECT) for r in existing)
        if has_higher_t1 and prov >= int(TrustTier.T2_LOCAL_WORKSPACE):
            return "conflict_pending"
        for r in existing:
            if prov <= int(r["provenance"]) or prov <= int(TrustTier.T1_HUMAN_DIRECT):
                conn.execute(
                    "UPDATE memory_items SET status = 'superseded', valid_to = ?, retired_at = ?, superseded_by = ? "
                    "WHERE memory_id = ?",
                    (now_ts, now_ts, memory_id, str(r["memory_id"])),
                )
                self._delete_fts(conn, str(r["memory_id"]), "memory_items")
        return status

    def upsert_memory_item(
        self,
        item: dict[str, Any],
        *,
        supersede_subject: bool = False,
        entities_text: str = "",
    ) -> dict[str, Any] | None:
        """Persist a bi-temporal memory item through Tombstone + 5-Wall Anti-Laundering gates."""
        now_ts = str(item.get("recorded_at") or now_iso_utc())
        text = scrub_memory_text(str(item.get("text") or ""))
        if not text:
            return None
        memory_id = str(item.get("memory_id") or f"mem_{uuid.uuid4().hex[:10]}")
        kind = str(item.get("kind") or "fact")
        subject_key = normalize_key(str(item.get("subject_key") or ""))
        scope = str(item.get("scope") or "global")
        transferable = 1 if item.get("transferable") else 0
        tech_tags = ",".join(sorted({t.strip().lower() for t in str(item.get("tech_tags") or "").split(",") if t.strip()}))
        src_tid = str(item.get("source_thread_id") or "main")
        src_nid = str(item.get("source_node_id") or "general")
        src_turn = int(item.get("source_turn_id") or 0)
        prov = _clamp_prov(item.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
        req_status = str(item.get("status") or "active")
        fhash = str(item.get("fact_hash") or fact_hash_for(text))
        valid_from = str(item.get("valid_from") or now_ts)
        valid_to = item.get("valid_to")
        anchors = item.get("verbatim_anchors")
        anchors_json = anchors if isinstance(anchors, str) else json.dumps(list(anchors or []), ensure_ascii=False)
        concepts = scrub_memory_text(str(item.get("canonical_concepts") or ""))

        with self._write_lock:
            conn = self._open_rw()
            try:
                if self._is_tombstoned_conn(
                    conn, thread_id=src_tid, turn_id=src_turn, fhash=fhash, text=text, recorded_at=now_ts,
                ):
                    return None
                eff_status = self._enforce_item_walls(
                    conn, memory_id=memory_id, kind=kind, subject_key=subject_key,
                    prov=prov, status=req_status, now_ts=now_ts, supersede_subject=supersede_subject,
                )
                conn.execute(
                    "INSERT OR REPLACE INTO memory_items ("
                    "memory_id, kind, subject_key, scope, transferable, tech_tags, source_thread_id, source_node_id, "
                    "source_turn_id, source_sha256, trace_path, provenance, status, confidence, text, verbatim_anchors, "
                    "canonical_concepts, fact_hash, recorded_at, retired_at, valid_from, valid_to, superseded_by, pending_reconcile"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        memory_id, kind, subject_key, scope, transferable, tech_tags, src_tid, src_nid, src_turn,
                        item.get("source_sha256"), str(item.get("trace_path") or ""), prov, eff_status,
                        float(item.get("confidence", 0.85)), text, anchors_json, concepts, fhash,
                        now_ts, item.get("retired_at"), valid_from, valid_to, item.get("superseded_by"),
                        1 if item.get("pending_reconcile") else 0,
                    ),
                )
                if eff_status == "active" and valid_to is None:
                    self._upsert_fts(
                        conn, record_id=memory_id, record_table="memory_items", scope=scope, provenance=prov,
                        title=subject_key or kind, canonical_concepts=concepts, entities_text=entities_text, body=text,
                    )
                else:
                    self._delete_fts(conn, memory_id, "memory_items")
                conn.commit()
                row = conn.execute("SELECT * FROM memory_items WHERE memory_id = ?", (memory_id,)).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    def upsert_commitment(self, item: dict[str, Any]) -> dict[str, Any] | None:
        """Persist a commitment or T2 artifact deadline enforcing the Zero-LLM Commitment Minting Wall."""
        now_ts = str(item.get("recorded_at") or now_iso_utc())
        title = scrub_memory_text(str(item.get("title") or ""))[:240]
        if not title:
            return None
        cid = str(item.get("commitment_id") or f"cmt_{uuid.uuid4().hex[:10]}")
        kind = str(item.get("kind") or "user_commitment")
        owner = str(item.get("owner") or "user")
        prov = _clamp_prov(item.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
        status = str(item.get("status") or "open")
        src_tid = str(item.get("source_thread_id") or "main")
        src_nid = str(item.get("source_node_id") or "general")
        src_turn = int(item.get("source_turn_id") or 0)
        scope = str(item.get("scope") or "global")

        # Wall 2: T3 NEVER mints open commitments; >=T2 NEVER mints user-owned commitments directly
        if prov >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) and status in ("open", "waiting_on"):
            status = "quarantined_untrusted"
        elif owner == "user" and prov >= int(TrustTier.T2_LOCAL_WORKSPACE) and status in ("open", "waiting_on"):
            status = "quarantined_untrusted"

        with self._write_lock:
            conn = self._open_rw()
            try:
                if self._is_tombstoned_conn(
                    conn, thread_id=src_tid, turn_id=src_turn, fhash=fact_hash_for(title), text=title, recorded_at=now_ts,
                ):
                    return None
                conn.execute(
                    "INSERT OR REPLACE INTO commitments ("
                    "commitment_id, kind, title, owner, status, due_at, lead_warn_days, waiting_on, progress_note, "
                    "scope, source_thread_id, source_node_id, source_turn_id, source_note_id, provenance, recorded_at, "
                    "resolved_at, resolution_thread_id, resolution_turn_id, last_surfaced_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        cid, kind, title, owner, status, item.get("due_at"), int(item.get("lead_warn_days", 7)),
                        scrub_memory_text(str(item.get("waiting_on") or "")),
                        scrub_memory_text(str(item.get("progress_note") or "")),
                        scope, src_tid, src_nid, src_turn, item.get("source_note_id"), prov, now_ts,
                        item.get("resolved_at"), item.get("resolution_thread_id"), item.get("resolution_turn_id"),
                        item.get("last_surfaced_at"),
                    ),
                )
                if status in ("open", "waiting_on"):
                    self._upsert_fts(
                        conn, record_id=cid, record_table="commitments", scope=scope, provenance=prov,
                        title=title, canonical_concepts="commitment deadline open-loop",
                        entities_text=str(item.get("waiting_on") or ""),
                        body=f"{title} {item.get('progress_note') or ''} {item.get('due_at') or ''}".strip(),
                    )
                else:
                    self._delete_fts(conn, cid, "commitments")
                conn.commit()
                row = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (cid,)).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    def update_commitment_status(
        self,
        commitment_id: str,
        *,
        status: str | None = None,
        progress_note: str | None = None,
        resolution_thread_id: str | None = None,
        resolution_turn_id: int | None = None,
        last_surfaced_at: str | None = None,
    ) -> bool:
        with self._write_lock:
            conn = self._open_rw()
            try:
                row = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (commitment_id,)).fetchone()
                if row is None:
                    return False
                new_status = status if status is not None else str(row["status"])
                new_note = scrub_memory_text(progress_note) if progress_note is not None else str(row["progress_note"] or "")
                res_at = now_iso_utc() if new_status in ("completed", "cancelled", "expired") else row["resolved_at"]
                res_tid = resolution_thread_id if resolution_thread_id is not None else row["resolution_thread_id"]
                res_turn = resolution_turn_id if resolution_turn_id is not None else row["resolution_turn_id"]
                surf_at = last_surfaced_at if last_surfaced_at is not None else row["last_surfaced_at"]
                conn.execute(
                    "UPDATE commitments SET status = ?, progress_note = ?, resolved_at = ?, "
                    "resolution_thread_id = ?, resolution_turn_id = ?, last_surfaced_at = ? WHERE commitment_id = ?",
                    (new_status, new_note, res_at, res_tid, res_turn, surf_at, commitment_id),
                )
                if new_status not in ("open", "waiting_on"):
                    self._delete_fts(conn, commitment_id, "commitments")
                conn.commit()
                return True
            finally:
                conn.close()




    # -- Forget / Hard Redact / Edit / Re-Home --


__all__ = [
    "MemoryStore",
    "fact_hash_for",
    "normalize_key",
    "sanitize_porter_fts5_query",
    "scrub_memory_text",
]
