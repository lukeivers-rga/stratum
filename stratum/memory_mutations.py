"""Forget/hard-redact cascades, item mutations, re-home, and snapshot/history queries for MemoryStore."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from stratum.contracts import TrustTier, now_iso_utc
from stratum.media import enrich_media_note_dict, unlink_media_backing_file
from stratum.memory_schema import _clamp_prov, fact_hash_for, normalize_key, scrub_memory_text

logger = logging.getLogger(__name__)


class _MemoryMutationsMixin:
    """Forget/hard-redact, item approval/edit, re-home, and UI snapshot queries."""


    def _forget_entity_or_topic(
        self,
        conn: sqlite3.Connection,
        *,
        target_kind: str,
        target_id: str,
        label: str,
        thread_id: str,
        clean_mode: str,
        now_ts: str,
    ) -> tuple[int, list[tuple[str, int]], list[str], list[tuple[str, str]]]:
        term = scrub_memory_text(label or target_id)
        nterm = normalize_key(term)
        if not nterm:
            return 0, [], [], []
        removed = 0
        turns: list[tuple[str, int]] = []
        unlinked: list[tuple[str, str]] = []
        esc = nterm.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pat = f"%{esc}%"
        for r in conn.execute("SELECT memory_id, source_thread_id, source_turn_id FROM memory_items WHERE lower(text) LIKE ? ESCAPE '\\' OR lower(subject_key) LIKE ? ESCAPE '\\'", (like_pat, like_pat)).fetchall():
            turns.append((str(r["source_thread_id"]), int(r["source_turn_id"])))
            conn.execute("DELETE FROM memory_items WHERE memory_id = ?", (str(r["memory_id"]),))
            self._delete_fts(conn, str(r["memory_id"]), "memory_items")
            removed += 1
        for r in conn.execute("SELECT commitment_id, source_thread_id, source_turn_id FROM commitments WHERE lower(title) LIKE ? ESCAPE '\\'", (like_pat,)).fetchall():
            turns.append((str(r["source_thread_id"]), int(r["source_turn_id"])))
            conn.execute("DELETE FROM commitments WHERE commitment_id = ?", (str(r["commitment_id"]),))
            self._delete_fts(conn, str(r["commitment_id"]), "commitments")
            removed += 1
        for r in conn.execute("SELECT note_id, source_uri FROM stack_notes WHERE lower(title) LIKE ? ESCAPE '\\' OR lower(thesis) LIKE ? ESCAPE '\\'", (like_pat, like_pat)).fetchall():
            nid = str(r["note_id"])
            unlinked.append((nid, str(r["source_uri"] or "")))
            for cr in conn.execute("SELECT commitment_id FROM commitments WHERE source_note_id = ?", (nid,)).fetchall():
                self._delete_fts(conn, str(cr["commitment_id"]), "commitments")
            conn.execute("DELETE FROM commitments WHERE source_note_id = ?", (nid,))
            conn.execute("DELETE FROM stack_notes WHERE note_id = ?", (nid,))
            self._delete_fts(conn, nid, "stack_notes")
            removed += 1
        conn.execute("DELETE FROM entities WHERE normalized_key = ? OR lower(canonical_name) LIKE ? ESCAPE '\\'", (nterm, like_pat))
        conn.execute(
            "INSERT INTO forget_tombstones (tombstone_id, kind, target_ref, source_thread_id, normalized_terms, mode, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (f"tmb_{uuid.uuid4().hex[:10]}", target_kind, target_id, thread_id or None, json.dumps([term]), clean_mode, now_ts),
        )
        return removed, turns, [term], unlinked

    def _unlink_note_backing_file(self, note_id: str, source_uri: str) -> None:
        if source_uri.startswith("media:"):
            unlink_media_backing_file(self.artifacts_dir, note_id, source_uri)
            return
        if not re.fullmatch(r"sn_[a-z0-9_-]{2,48}", note_id or ""):
            return
        if source_uri.startswith("https://"):
            base_dir = self.web_captures_dir
        elif source_uri.startswith("artifact:"):
            base_dir = self.artifacts_dir
        else:
            return
        cand = base_dir / f"{note_id}.txt"
        if not cand.exists() or cand.is_symlink():
            return
        base_real = os.path.realpath(str(base_dir))
        cand_real = os.path.realpath(str(cand))
        if cand_real == base_real or not cand_real.startswith(base_real.rstrip(os.sep) + os.sep):
            return
        try:
            cand.unlink()
        except OSError as exc:
            logger.debug("Failed unlinking forgotten note backing file %s: %s", cand.name, exc)

    def _forget_note_record(
        self,
        conn: sqlite3.Connection,
        *,
        target_id: str,
        clean_mode: str,
        now_ts: str,
    ) -> tuple[int, list[str], str]:
        row = conn.execute("SELECT * FROM stack_notes WHERE note_id = ?", (target_id,)).fetchone()
        if row is None:
            return 0, [], ""
        src_uri = str(row["source_uri"] or "")
        conn.execute("DELETE FROM stack_notes WHERE note_id = ?", (target_id,))
        self._delete_fts(conn, target_id, "stack_notes")
        conn.execute("DELETE FROM memory_edges WHERE src_id = ? OR dst_id = ?", (target_id, target_id))
        cmt_rows = conn.execute("SELECT commitment_id FROM commitments WHERE source_note_id = ?", (target_id,)).fetchall()
        for cr in cmt_rows:
            self._delete_fts(conn, str(cr["commitment_id"]), "commitments")
        conn.execute("DELETE FROM commitments WHERE source_note_id = ?", (target_id,))
        conn.execute(
            "INSERT INTO forget_tombstones (tombstone_id, kind, target_ref, normalized_terms, mode, created_at) "
            "VALUES (?, 'note_id', ?, ?, ?, ?)",
            (f"tmb_{uuid.uuid4().hex[:10]}", target_id, json.dumps([str(row["title"])]), clean_mode, now_ts),
        )
        return 1, [str(row["title"])], src_uri

    def forget_target(
        self,
        *,
        mode: str = "forget_memory",
        target_kind: str,
        target_id: str,
        label: str = "",
        thread_id: str = "",
    ) -> dict[str, Any]:
        """Atomically delete matching records, insert anti-zombie tombstones, and purge RAM ring buffer."""
        clean_mode = "hard_redact" if mode == "hard_redact" else "forget_memory"
        now_ts = now_iso_utc()
        affected_turns: list[tuple[str, int]] = []
        scrub_terms: list[str] = []
        removed = 0
        unlinked_notes: list[tuple[str, str]] = []

        with self._write_lock:
            conn = self._open_rw()
            try:
                if target_kind == "memory_item":
                    row = conn.execute("SELECT * FROM memory_items WHERE memory_id = ?", (target_id,)).fetchone()
                    if row is not None:
                        affected_turns.append((str(row["source_thread_id"]), int(row["source_turn_id"])))
                        scrub_terms.append(str(row["text"]))
                        conn.execute("DELETE FROM memory_items WHERE memory_id = ?", (target_id,))
                        self._delete_fts(conn, target_id, "memory_items")
                        conn.execute("DELETE FROM memory_edges WHERE src_id = ? OR dst_id = ?", (target_id, target_id))
                        conn.execute(
                            "INSERT INTO forget_tombstones (tombstone_id, kind, target_ref, source_thread_id, source_turn_id, fact_hash, normalized_terms, mode, created_at) "
                            "VALUES (?, 'turn_fact', ?, ?, ?, ?, '[]', ?, ?)",
                            (f"tmb_{uuid.uuid4().hex[:10]}", target_id, str(row["source_thread_id"]), int(row["source_turn_id"]), str(row["fact_hash"] or fact_hash_for(str(row["text"]))), clean_mode, now_ts),
                        )
                        removed += 1
                elif target_kind == "commitment":
                    row = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (target_id,)).fetchone()
                    if row is not None:
                        affected_turns.append((str(row["source_thread_id"]), int(row["source_turn_id"])))
                        scrub_terms.append(str(row["title"]))
                        conn.execute("DELETE FROM commitments WHERE commitment_id = ?", (target_id,))
                        self._delete_fts(conn, target_id, "commitments")
                        conn.execute(
                            "INSERT INTO forget_tombstones (tombstone_id, kind, target_ref, source_thread_id, source_turn_id, fact_hash, normalized_terms, mode, created_at) "
                            "VALUES (?, 'turn_fact', ?, ?, ?, ?, '[]', ?, ?)",
                            (f"tmb_{uuid.uuid4().hex[:10]}", target_id, str(row["source_thread_id"]), int(row["source_turn_id"]), fact_hash_for(str(row["title"])), clean_mode, now_ts),
                        )
                        removed += 1
                elif target_kind == "note":
                    removed, scrub_terms, src_uri = self._forget_note_record(conn, target_id=target_id, clean_mode=clean_mode, now_ts=now_ts)
                    if removed and src_uri:
                        unlinked_notes.append((target_id, src_uri))
                elif target_kind in ("entity", "topic"):
                    removed, affected_turns, scrub_terms, unlinked_notes = self._forget_entity_or_topic(
                        conn, target_kind=target_kind, target_id=target_id, label=label,
                        thread_id=thread_id, clean_mode=clean_mode, now_ts=now_ts,
                    )
                else:
                    raise ValueError(f"Unsupported forget target_kind: {target_kind!r}")
                conn.commit()
            finally:
                conn.close()

        for nid, suri in unlinked_notes:
            self._unlink_note_backing_file(nid, suri)
        for tid, trn in affected_turns:
            self.purge_recent_t1(thread_id=tid, turn_id=trn)
        if scrub_terms:
            self.purge_recent_t1(terms=scrub_terms)
        return {
            "mode": clean_mode,
            "removed_count": removed,
            "affected_turns": list(dict.fromkeys(affected_turns)),
            "scrub_terms": [t for t in scrub_terms if t],
        }

    def _mutate_memory_row(self, conn: sqlite3.Connection, act: str, record_id: str, text: str, now_ts: str) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM memory_items WHERE memory_id = ?", (record_id,)).fetchone()
        if row is None:
            raise KeyError(f"Memory item not found: {record_id!r}")
        if act == "edit":
            new_txt = scrub_memory_text(text)
            if not new_txt:
                raise ValueError("Updated memory text must not be empty.")
            conn.execute(
                "UPDATE memory_items SET text = ?, fact_hash = ?, provenance = ?, recorded_at = ? WHERE memory_id = ?",
                (new_txt, fact_hash_for(new_txt), int(TrustTier.T1_HUMAN_DIRECT), now_ts, record_id),
            )
            if str(row["status"]) == "active":
                self._upsert_fts(
                    conn, record_id=record_id, record_table="memory_items", scope=str(row["scope"]),
                    provenance=int(TrustTier.T1_HUMAN_DIRECT), title=str(row["subject_key"] or row["kind"]),
                    canonical_concepts=str(row["canonical_concepts"] or ""), entities_text="", body=new_txt,
                )
        elif act == "approve":
            conn.execute("UPDATE memory_items SET status = 'active', provenance = ? WHERE memory_id = ?", (int(TrustTier.T1_HUMAN_DIRECT), record_id))
            self._upsert_fts(
                conn, record_id=record_id, record_table="memory_items", scope=str(row["scope"]),
                provenance=int(TrustTier.T1_HUMAN_DIRECT), title=str(row["subject_key"] or row["kind"]),
                canonical_concepts=str(row["canonical_concepts"] or ""), entities_text="", body=str(row["text"]),
            )
        elif act == "dismiss":
            conn.execute("DELETE FROM memory_items WHERE memory_id = ?", (record_id,))
            self._delete_fts(conn, record_id, "memory_items")
            conn.commit()
            return {"record_id": record_id, "dismissed": True}
        else:
            raise ValueError(f"Unsupported action {act!r} for memory_items.")
        conn.commit()
        updated = conn.execute("SELECT * FROM memory_items WHERE memory_id = ?", (record_id,)).fetchone()
        return dict(updated) if updated is not None else {}

    def _mutate_commitment_row(
        self, conn: sqlite3.Connection, act: str, record_id: str, text: str, title: str, due_at: str | None, now_ts: str
    ) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (record_id,)).fetchone()
        if row is None:
            raise KeyError(f"Open loop not found: {record_id!r}")
        if act == "edit":
            new_title = scrub_memory_text(title or text)
            if not new_title:
                raise ValueError("Updated open loop title must not be empty.")
            conn.execute("UPDATE commitments SET title = ?, due_at = ? WHERE commitment_id = ?", (new_title, due_at if due_at is not None else row["due_at"], record_id))
        elif act == "complete":
            conn.execute("UPDATE commitments SET status = 'completed', resolved_at = ? WHERE commitment_id = ?", (now_ts, record_id))
            self._delete_fts(conn, record_id, "commitments")
        elif act in ("approve", "promote_deadline"):
            conn.execute(
                "UPDATE commitments SET kind = 'user_commitment', owner = 'user', status = 'open', provenance = ? WHERE commitment_id = ?",
                (int(TrustTier.T1_HUMAN_DIRECT), record_id),
            )
            self._upsert_fts(
                conn, record_id=record_id, record_table="commitments", scope=str(row["scope"]),
                provenance=int(TrustTier.T1_HUMAN_DIRECT), title=str(row["title"]),
                canonical_concepts="commitment deadline open-loop", entities_text=str(row["waiting_on"] or ""), body=str(row["title"]),
            )
        elif act == "dismiss":
            conn.execute("DELETE FROM commitments WHERE commitment_id = ?", (record_id,))
            self._delete_fts(conn, record_id, "commitments")
            conn.commit()
            return {"record_id": record_id, "dismissed": True}
        else:
            raise ValueError(f"Unsupported action {act!r} for commitments.")
        conn.commit()
        updated = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (record_id,)).fetchone()
        return dict(updated) if updated is not None else {}

    def mutate_item(
        self,
        *,
        action: str,
        record_table: str,
        record_id: str,
        text: str = "",
        title: str = "",
        due_at: str | None = None,
    ) -> dict[str, Any]:
        """Apply human 1-click actions (`edit`, `approve`, `dismiss`, `complete`, `promote_deadline`)."""
        act = (action or "").strip().lower()
        now_ts = now_iso_utc()
        with self._write_lock:
            conn = self._open_rw()
            try:
                if record_table == "memory_items":
                    return self._mutate_memory_row(conn, act, record_id, text, now_ts)
                if record_table == "commitments":
                    return self._mutate_commitment_row(conn, act, record_id, text, title, due_at, now_ts)
                raise ValueError(f"Unsupported record_table: {record_table!r}")
            finally:
                conn.close()

    def rehome_turn_records(self, *, thread_id: str, turn_id: int, target_node_id: str) -> int:
        """Atomically move memory items and commitments for composite `(thread_id, turn_id)` to `target_node_id`."""
        changed = 0
        with self._write_lock:
            conn = self._open_rw()
            try:
                c1 = conn.execute(
                    "UPDATE memory_items SET source_node_id = ? WHERE source_thread_id = ? AND source_turn_id = ?",
                    (target_node_id, thread_id, int(turn_id)),
                )
                c2 = conn.execute(
                    "UPDATE commitments SET source_node_id = ? WHERE source_thread_id = ? AND source_turn_id = ?",
                    (target_node_id, thread_id, int(turn_id)),
                )
                conn.commit()
                changed = int(c1.rowcount or 0) + int(c2.rowcount or 0)
            finally:
                conn.close()
        with self._ring_lock:
            for rec in self._recent_t1:
                if rec["thread_id"] == thread_id and rec["turn_id"] == int(turn_id):
                    rec["node_id"] = target_node_id
        return changed

    # -- Read Queries for Lazy UI Hydration & Bi-Temporal History --

    def get_note(self, note_id: str) -> dict[str, Any] | None:
        row = self.ro_conn().execute("SELECT * FROM stack_notes WHERE note_id = ?", (note_id,)).fetchone()
        return dict(row) if row is not None else None

    def memory_counts(self) -> dict[str, int]:
        conn = self.ro_conn()
        rules = conn.execute("SELECT COUNT(*) FROM memory_items WHERE kind = 'constraint' AND status = 'active' AND valid_to IS NULL").fetchone()[0]
        facts = conn.execute("SELECT COUNT(*) FROM memory_items WHERE kind IN ('fact','decision','architectural_precedent') AND status = 'active' AND valid_to IS NULL").fetchone()[0]
        arts = conn.execute("SELECT COUNT(*) FROM stack_notes WHERE doc_status NOT IN ('superseded','expired','archived') AND valid_to IS NULL").fetchone()[0]
        loops = conn.execute("SELECT COUNT(*) FROM commitments WHERE status IN ('open','waiting_on')").fetchone()[0]
        pend_m = conn.execute("SELECT COUNT(*) FROM memory_items WHERE status IN ('quarantined_untrusted','conflict_pending')").fetchone()[0]
        pend_c = conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'quarantined_untrusted'").fetchone()[0]
        return {
            "shared_rules": int(rules),
            "artifacts": int(arts),
            "facts": int(facts),
            "open_loops": int(loops),
            "pending_review": int(pend_m) + int(pend_c),
            "stale_artifacts": 0,
        }

    def list_memory_snapshot(
        self,
        *,
        attached_note_ids: tuple[str, ...] | list[str] = (),
        include_history: bool = False,
        stale_checker: Any = None,
    ) -> dict[str, Any]:
        conn = self.ro_conn()
        attached_set = set(attached_note_ids)
        rules_rows = conn.execute(
            "SELECT memory_id, text, scope, subject_key, source_thread_id, source_node_id, source_turn_id, valid_from, recorded_at, status "
            "FROM memory_items WHERE kind = 'constraint' AND status = 'active' AND valid_to IS NULL ORDER BY recorded_at DESC LIMIT 80"
        ).fetchall()
        fact_sql = (
            "SELECT memory_id, kind, text, scope, subject_key, source_thread_id, source_node_id, source_turn_id, "
            "valid_from, valid_to, recorded_at, superseded_by, status FROM memory_items "
            "WHERE kind IN ('fact','decision','architectural_precedent') "
            + ("AND status IN ('active','superseded') " if include_history else "AND status = 'active' AND valid_to IS NULL ")
            + "ORDER BY recorded_at DESC LIMIT 100"
        )
        facts_rows = conn.execute(fact_sql).fetchall()
        notes_rows = conn.execute(
            "SELECT note_id, title, source_uri, source_sha256, doc_type, doc_status, thesis, precedence_md, invariants_md, section_map_md, token_est, compiled_at "
            "FROM stack_notes WHERE doc_status NOT IN ('superseded','expired','archived') AND valid_to IS NULL ORDER BY compiled_at DESC LIMIT 80"
        ).fetchall()
        loops_rows = conn.execute(
            "SELECT commitment_id, kind, title, owner, status, due_at, waiting_on, progress_note, scope, source_thread_id, source_node_id, source_turn_id, recorded_at "
            "FROM commitments WHERE status IN ('open','waiting_on') ORDER BY COALESCE(due_at, '9999-12-31') ASC, recorded_at DESC LIMIT 80"
        ).fetchall()

        pending: list[dict[str, Any]] = []
        for r in conn.execute(
            "SELECT memory_id, kind, subject_key, text, source_thread_id, source_node_id, source_turn_id, recorded_at "
            "FROM memory_items WHERE status IN ('quarantined_untrusted','conflict_pending') ORDER BY recorded_at DESC LIMIT 40"
        ).fetchall():
            pending.append({
                "record_id": str(r["memory_id"]),
                "record_table": "memory_items",
                "kind": str(r["kind"]),
                "title": str(r["subject_key"] or r["kind"]),
                "text": str(r["text"]),
                "source_thread_id": str(r["source_thread_id"]),
                "source_node_id": str(r["source_node_id"]),
                "source_turn_id": int(r["source_turn_id"]),
                "recorded_at": str(r["recorded_at"]),
            })
        for r in conn.execute(
            "SELECT commitment_id, kind, title, source_thread_id, source_node_id, source_turn_id, recorded_at "
            "FROM commitments WHERE status = 'quarantined_untrusted' ORDER BY recorded_at DESC LIMIT 40"
        ).fetchall():
            pending.append({
                "record_id": str(r["commitment_id"]),
                "record_table": "commitments",
                "kind": str(r["kind"]),
                "title": str(r["title"]),
                "text": str(r["title"]),
                "source_thread_id": str(r["source_thread_id"]),
                "source_node_id": str(r["source_node_id"]),
                "source_turn_id": int(r["source_turn_id"]),
                "recorded_at": str(r["recorded_at"]),
            })

        artifacts: list[dict[str, Any]] = []
        stale_count = 0
        for r in notes_rows:
            rec = enrich_media_note_dict(dict(r))
            stale = bool(stale_checker(rec)) if callable(stale_checker) else False
            if stale:
                stale_count += 1
            rec["stale_on_disk"] = stale
            rec["attached"] = str(rec["note_id"]) in attached_set
            rec.pop("source_sha256", None)
            rec.pop("precedence_md", None)
            artifacts.append(rec)

        return {
            "shared_rules": [dict(r) for r in rules_rows],
            "artifacts": artifacts,
            "facts": [dict(r) for r in facts_rows],
            "open_loops": [dict(r) for r in loops_rows],
            "pending_review": pending,
            "stale_count": stale_count,
        }

    def get_history(self, *, memory_id: str = "", subject_key: str = "", note_id: str = "") -> dict[str, Any]:
        conn = self.ro_conn()
        if note_id:
            seed = conn.execute("SELECT source_uri FROM stack_notes WHERE note_id = ?", (note_id,)).fetchone()
            if seed is None:
                return {"subject_key": note_id, "items": []}
            rows = conn.execute(
                "SELECT note_id AS memory_id, doc_type AS kind, thesis AS text, doc_status AS status, "
                "valid_from, valid_to, compiled_at AS recorded_at, valid_to AS retired_at, superseded_by, "
                "'' AS source_thread_id, '' AS source_node_id, 0 AS source_turn_id "
                "FROM stack_notes WHERE source_uri = ? ORDER BY compiled_at ASC",
                (str(seed["source_uri"]),),
            ).fetchall()
            return {"subject_key": str(seed["source_uri"]), "items": [dict(r) for r in rows]}

        target_subject = normalize_key(subject_key)
        if not target_subject and memory_id:
            seed = conn.execute("SELECT subject_key, memory_id FROM memory_items WHERE memory_id = ?", (memory_id,)).fetchone()
            if seed is None:
                return {"subject_key": memory_id, "items": []}
            target_subject = str(seed["subject_key"] or "")
            if not target_subject:
                row = conn.execute(
                    "SELECT memory_id, kind, text, status, valid_from, valid_to, recorded_at, retired_at, superseded_by, "
                    "source_thread_id, source_node_id, source_turn_id FROM memory_items WHERE memory_id = ?",
                    (memory_id,),
                ).fetchall()
                return {"subject_key": memory_id, "items": [dict(r) for r in row]}

        if not target_subject:
            return {"subject_key": "", "items": []}
        rows = conn.execute(
            "SELECT memory_id, kind, text, status, valid_from, valid_to, recorded_at, retired_at, superseded_by, "
            "source_thread_id, source_node_id, source_turn_id FROM memory_items "
            "WHERE subject_key = ? ORDER BY recorded_at ASC",
            (target_subject,),
        ).fetchall()
        return {"subject_key": target_subject, "items": [dict(r) for r in rows]}

    def upsert_entity_and_aliases(
        self,
        *,
        canonical_name: str,
        entity_type: str = "project",
        aliases: list[str] | tuple[str, ...] = (),
        provenance: int = int(TrustTier.T2_LOCAL_WORKSPACE),
        source_ref: str = "",
    ) -> str | None:
        """Upsert canonical entity and aliases while forbidding T3 alias hijacks onto T1/T2 entities."""
        clean_name = scrub_memory_text(canonical_name)[:160]
        nkey = normalize_key(clean_name)
        if not nkey:
            return None
        prov = _clamp_prov(provenance)
        now_ts = now_iso_utc()

        with self._write_lock:
            conn = self._open_rw()
            try:
                existing = conn.execute("SELECT entity_id, provenance FROM entities WHERE normalized_key = ?", (nkey,)).fetchone()
                if existing is not None:
                    eid = str(existing["entity_id"])
                    existing_prov = int(existing["provenance"])
                    # Wall 4: T3 NEVER merges aliases onto an existing T1/T2 entity!
                    if prov >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) and existing_prov < int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                        return None
                    if prov < existing_prov:
                        conn.execute("UPDATE entities SET provenance = ? WHERE entity_id = ?", (prov, eid))
                else:
                    eid = f"ent_{hashlib.sha256(nkey.encode('utf-8')).hexdigest()[:12]}"
                    conn.execute(
                        "INSERT INTO entities (entity_id, canonical_name, entity_type, normalized_key, provenance, first_seen_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (eid, clean_name, str(entity_type or "project"), nkey, prov, now_ts),
                    )
                all_aliases = [clean_name, *[str(a) for a in aliases]]
                for raw_a in all_aliases:
                    anorm = normalize_key(raw_a)
                    if not anorm:
                        continue
                    # Never attach a T3 alias onto a T1/T2 target via alias collision
                    if prov >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                        clash = conn.execute(
                            "SELECT e.provenance FROM entity_aliases ea JOIN entities e ON e.entity_id = ea.entity_id "
                            "WHERE ea.alias_norm = ? AND e.provenance < ?",
                            (anorm, int(TrustTier.T3_EXTERNAL_UNTRUSTED)),
                        ).fetchone()
                        if clash is not None:
                            continue
                    conn.execute(
                        "INSERT OR IGNORE INTO entity_aliases (alias_norm, entity_id, raw_alias, source_ref, provenance) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (anorm, eid, scrub_memory_text(raw_a)[:160], source_ref[:160], prov),
                    )
                conn.commit()
                return eid
            finally:
                conn.close()

    def add_edge(
        self,
        *,
        src_type: str,
        src_id: str,
        rel_type: str,
        dst_type: str,
        dst_id: str,
        citation_loc: str = "",
        valid_from: str = "",
        valid_to: str | None = None,
        provenance: int = int(TrustTier.T2_LOCAL_WORKSPACE),
        confidence: float = 0.90,
    ) -> str:
        eid = f"edg_{hashlib.sha256(f'{src_type}:{src_id}:{rel_type}:{dst_type}:{dst_id}'.encode()).hexdigest()[:14]}"
        prov = _clamp_prov(provenance)
        vf = valid_from or now_iso_utc()
        with self._write_lock:
            conn = self._open_rw()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO memory_edges ("
                    "edge_id, src_type, src_id, rel_type, dst_type, dst_id, citation_loc, valid_from, valid_to, provenance, confidence"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (eid, src_type, src_id, rel_type, dst_type, dst_id, citation_loc[:160], vf, valid_to, prov, float(confidence)),
                )
                conn.commit()
                return eid
            finally:
                conn.close()

    def commit_dream_output(
        self,
        batch: dict[str, Any],
        *,
        source_provenances: dict[tuple[str, int], int],
    ) -> dict[str, int]:
        """Commit async consolidator output through Wall 1 monotonic provenance ceiling + Walls 2-4."""
        counts = {"items": 0, "commitments": 0, "entities": 0, "edges": 0, "quarantined": 0, "skipped_tombstoned": 0}
        cited = batch.get("cited_sources") or []
        if not cited:
            ceiling = int(TrustTier.T3_EXTERNAL_UNTRUSTED)
        else:
            provs = [
                source_provenances.get((str(c.get("thread_id") or ""), int(c.get("turn_id") or 0)), int(TrustTier.T3_EXTERNAL_UNTRUSTED))
                for c in cited if isinstance(c, dict)
            ]
            ceiling = max(provs) if provs else int(TrustTier.T3_EXTERNAL_UNTRUSTED)

        for raw_item in batch.get("memory_items") or []:
            if not isinstance(raw_item, dict):
                continue
            item = dict(raw_item)
            item["provenance"] = max(ceiling, _clamp_prov(item.get("provenance", ceiling)))
            res = self.upsert_memory_item(item, supersede_subject=bool(item.get("supersede_subject", False)))
            if res is None:
                counts["skipped_tombstoned"] += 1
            else:
                counts["items"] += 1
                if res.get("status") == "quarantined_untrusted":
                    counts["quarantined"] += 1

        for raw_cmt in batch.get("commitments") or []:
            if not isinstance(raw_cmt, dict):
                continue
            cmt = dict(raw_cmt)
            cmt["provenance"] = max(ceiling, _clamp_prov(cmt.get("provenance", ceiling)))
            res_c = self.upsert_commitment(cmt)
            if res_c is None:
                counts["skipped_tombstoned"] += 1
            else:
                counts["commitments"] += 1
                if res_c.get("status") == "quarantined_untrusted":
                    counts["quarantined"] += 1

        for raw_ent in batch.get("entities") or []:
            if not isinstance(raw_ent, dict):
                continue
            eid = self.upsert_entity_and_aliases(
                canonical_name=str(raw_ent.get("canonical_name") or ""),
                entity_type=str(raw_ent.get("entity_type") or "project"),
                aliases=list(raw_ent.get("aliases") or []),
                provenance=max(ceiling, _clamp_prov(raw_ent.get("provenance", ceiling))),
                source_ref=str(raw_ent.get("source_ref") or "dream"),
            )
            if eid:
                counts["entities"] += 1

        for raw_e in batch.get("edges") or []:
            if not isinstance(raw_e, dict):
                continue
            self.add_edge(
                src_type=str(raw_e.get("src_type") or "memory_item"),
                src_id=str(raw_e.get("src_id") or ""),
                rel_type=str(raw_e.get("rel_type") or "mentions"),
                dst_type=str(raw_e.get("dst_type") or "entity"),
                dst_id=str(raw_e.get("dst_id") or ""),
                citation_loc=str(raw_e.get("citation_loc") or ""),
                provenance=max(ceiling, _clamp_prov(raw_e.get("provenance", ceiling))),
            )
            counts["edges"] += 1
        return counts
