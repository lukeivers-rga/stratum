"""Super-Thread Container Store & Zero-Loss Migration (`state_dir/threads/<thread_id>/`).

Organizes long-lived permanent super-conversations per workspace while keeping workspace-shared
artifacts (`budget_ledger.json`, `scars.jsonl`, `user_profile.json`, `taste_profile.json`,
`mcp_manifest_lock.json`, `skills/`) at the `state_dir/` root.

Security invariants:
  - Strict `thread_id` allowlist (`^[a-z0-9][a-z0-9_-]{0,47}$`) + `realpath` containment inside
    `state_dir/threads/` on every lookup, mutation, and trace read.
  - Zero auto-creation of arbitrary thread directories from chat or trace endpoints.
  - Symlinks rejected during legacy migration and trace resolution.
  - Titles sanitized via `strip_bidi_and_control()`, max 80 chars, zero Unicode em dashes.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stratum.contracts import ActiveRunRegistry, now_iso_utc, strip_bidi_and_control
from stratum.permanent_thread import PermanentThreadEngine
from stratum.security import is_within as _is_within

logger = logging.getLogger(__name__)

THREAD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ALLOWED_THREAD_ORIGINS = frozenset({"root", "promoted_node", "merged_topics"})
MAX_THREAD_TITLE_CHARS = 80
_LEGACY_ITEMS: tuple[str, ...] = (
    "events.jsonl",
    "nodes",
    "topics",
    "traces",
    "graph_index.json",
    "timings.jsonl",
)


def sanitize_thread_title(raw: str, *, fallback: str = "Main thread") -> str:
    """Sanitize a thread title (strip BiDi/control chars, zero em dashes, <= 80 chars)."""
    cleaned = strip_bidi_and_control(str(raw or "")).replace("\u2014", " - ")
    collapsed = " ".join(cleaned.split()).strip()
    if not collapsed:
        return fallback
    return collapsed[:MAX_THREAD_TITLE_CHARS].strip() or fallback


@dataclass
class ThreadMeta:
    """Persistent index metadata for one super-thread container."""

    thread_id: str
    title: str
    created_at: str = field(default_factory=now_iso_utc)
    updated_at: str = field(default_factory=now_iso_utc)
    archived: bool = False
    origin: str = "root"
    source_node_ids: list[str] = field(default_factory=list)
    parent_thread_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "thread_id": self.thread_id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "archived": bool(self.archived),
            "origin": self.origin if self.origin in ALLOWED_THREAD_ORIGINS else "root",
            "source_node_ids": list(self.source_node_ids),
            "parent_thread_id": self.parent_thread_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ThreadMeta":
        tid = str(data.get("thread_id") or "").strip().lower()
        origin = str(data.get("origin") or "root").strip()
        if origin not in ALLOWED_THREAD_ORIGINS:
            origin = "root"
        raw_sources = data.get("source_node_ids")
        sources = [str(s).strip() for s in raw_sources if str(s).strip()] if isinstance(raw_sources, list) else []
        parent_tid = str(data.get("parent_thread_id") or "").strip().lower()
        if parent_tid and not THREAD_ID_RE.match(parent_tid):
            parent_tid = ""
        return cls(
            thread_id=tid,
            title=sanitize_thread_title(str(data.get("title") or ""), fallback=tid.replace("_", " ").title() or "Thread"),
            created_at=str(data.get("created_at") or now_iso_utc()),
            updated_at=str(data.get("updated_at") or now_iso_utc()),
            archived=bool(data.get("archived", False)),
            origin=origin,
            source_node_ids=sources[:16],
            parent_thread_id=parent_tid,
        )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


class SuperThreadStore:
    """Manages multiple isolated `PermanentThreadEngine` super-threads under `state_dir/threads/`."""

    def __init__(self, state_dir: Path | str, *, fold_tokens: int | None = None) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.threads_root = (self.state_dir / "threads").resolve()
        self.index_path = self.state_dir / "threads_index.json"
        self.fold_tokens: int | None = int(fold_tokens) if fold_tokens is not None else None
        self._lock = threading.RLock()
        self._threads: dict[str, ThreadMeta] = {}
        self._engines: dict[str, PermanentThreadEngine] = {}
        self.active_thread_id: str = "main"
        self._load_or_migrate()

    def _safe_thread_dir(self, thread_id: str) -> Path:
        if not THREAD_ID_RE.match(thread_id):
            raise ValueError(f"Invalid thread_id: {thread_id!r}")
        root_real = Path(os.path.realpath(self.threads_root))
        cand = self.threads_root / thread_id
        cand_real = Path(os.path.realpath(cand))
        if not _is_within(cand_real, root_real):
            raise PermissionError(f"Thread directory escapes threads root: {thread_id!r}")
        return cand

    def _save_index_unlocked(self) -> None:
        payload = {
            "schema_version": 1,
            "active_thread_id": self.active_thread_id,
            "threads": [m.to_dict() for m in self._threads.values()],
        }
        _atomic_write_json(self.index_path, payload)

    def _migrate_legacy_root_into_main(self, main_dir: Path) -> None:
        main_dir.mkdir(parents=True, exist_ok=True)
        state_real = Path(os.path.realpath(self.state_dir))
        for name in _LEGACY_ITEMS:
            src = self.state_dir / name
            if not src.exists() and not src.is_symlink():
                continue
            if src.is_symlink():
                logger.warning("Skipping symlink during legacy thread migration: %s", name)
                continue
            src_real = Path(os.path.realpath(src))
            if not _is_within(src_real, state_real):
                logger.warning("Skipping out-of-state path during legacy thread migration: %s", name)
                continue
            dst = main_dir / name
            if dst.exists():
                continue
            shutil.move(str(src), str(dst))

    def _load_or_migrate(self) -> None:
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.threads_root.mkdir(parents=True, exist_ok=True)
            if not self.index_path.is_file():
                main_dir = self._safe_thread_dir("main")
                self._migrate_legacy_root_into_main(main_dir)
                now = now_iso_utc()
                self._threads["main"] = ThreadMeta(thread_id="main", title="Main thread", created_at=now, updated_at=now)
                self.active_thread_id = "main"
                self._save_index_unlocked()
                return

            try:
                raw = json.loads(self.index_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Resetting unreadable threads_index.json (%s); recovering main thread.", exc)
                raw = {}

            for item in raw.get("threads", []) if isinstance(raw, dict) else []:
                if not isinstance(item, dict):
                    continue
                meta = ThreadMeta.from_dict(item)
                if not THREAD_ID_RE.match(meta.thread_id):
                    continue
                try:
                    tdir = self._safe_thread_dir(meta.thread_id)
                except (ValueError, PermissionError) as exc:
                    logger.warning("Ignoring invalid thread entry %s: %s", meta.thread_id, exc)
                    continue
                tdir.mkdir(parents=True, exist_ok=True)
                self._threads[meta.thread_id] = meta

            if not self._threads:
                now = now_iso_utc()
                self._safe_thread_dir("main").mkdir(parents=True, exist_ok=True)
                self._threads["main"] = ThreadMeta(thread_id="main", title="Main thread", created_at=now, updated_at=now)

            saved_active = str(raw.get("active_thread_id") or "") if isinstance(raw, dict) else ""
            if saved_active in self._threads and not self._threads[saved_active].archived:
                self.active_thread_id = saved_active
            else:
                live = [m for m in self._threads.values() if not m.archived]
                if not live:
                    first = next(iter(self._threads.values()))
                    first.archived = False
                    self.active_thread_id = first.thread_id
                else:
                    live.sort(key=lambda m: m.updated_at, reverse=True)
                    self.active_thread_id = live[0].thread_id
            self._save_index_unlocked()

    @property
    def active_engine(self) -> PermanentThreadEngine:
        return self.get_engine(self.active_thread_id)

    def set_active_engine(self, engine: PermanentThreadEngine) -> None:
        with self._lock:
            self._engines[self.active_thread_id] = engine

    def resolve_thread_id(self, raw_id: str | None, *, allow_archived: bool = False) -> str:
        with self._lock:
            if raw_id is None or not str(raw_id).strip():
                return self.active_thread_id
            tid = str(raw_id).strip()
            if not THREAD_ID_RE.match(tid):
                raise ValueError(f"Invalid thread_id format: {tid!r}")
            meta = self._threads.get(tid)
            if meta is None:
                raise KeyError(f"Thread not found: {tid!r}")
            if meta.archived and not allow_archived:
                raise ValueError(f"Thread is archived: {tid!r}. Restore it before continuing.")
            self._safe_thread_dir(tid)
            return tid

    def get_meta(self, thread_id: str) -> ThreadMeta:
        with self._lock:
            tid = self.resolve_thread_id(thread_id, allow_archived=True)
            return self._threads[tid]

    def get_engine(self, thread_id: str) -> PermanentThreadEngine:
        with self._lock:
            tid = self.resolve_thread_id(thread_id, allow_archived=True)
            eng = self._engines.get(tid)
            if eng is None:
                tdir = self._safe_thread_dir(tid)
                tdir.mkdir(parents=True, exist_ok=True)
                eng = PermanentThreadEngine(tdir, fold_tokens=self.fold_tokens)
                self._engines[tid] = eng
            return eng

    def touch_thread(self, thread_id: str) -> None:
        with self._lock:
            meta = self._threads.get(thread_id)
            if meta is not None:
                meta.updated_at = now_iso_utc()
                self._save_index_unlocked()

    def _allocate_thread_id(self, title: str) -> str:
        slug_tokens = re.findall(r"[a-z0-9]+", title.lower())
        base = "_".join(slug_tokens[:3])[:28] if slug_tokens else "thread"
        if not base or not base[0].isalnum():
            base = f"t_{base}"
        cand = base
        if cand in self._threads or not THREAD_ID_RE.match(cand):
            cand = f"{base[:36]}_{uuid.uuid4().hex[:6]}"
        while cand in self._threads:
            cand = f"t_{uuid.uuid4().hex[:8]}"
        return cand

    def create_thread(
        self,
        *,
        title: str = "",
        origin: str = "root",
        source_node_ids: list[str] | None = None,
        parent_thread_id: str = "",
        activate: bool = True,
    ) -> ThreadMeta:
        with self._lock:
            default_title = f"Thread {len(self._threads) + 1}"
            clean_title = sanitize_thread_title(title, fallback=default_title)
            clean_origin = origin if origin in ALLOWED_THREAD_ORIGINS else "root"
            clean_sources = [str(s).strip()[:64] for s in (source_node_ids or []) if str(s).strip()][:16]
            clean_parent = parent_thread_id.strip().lower() if parent_thread_id else ""
            if clean_parent and clean_parent not in self._threads:
                clean_parent = ""
            tid = self._allocate_thread_id(clean_title)
            tdir = self._safe_thread_dir(tid)
            tdir.mkdir(parents=True, exist_ok=True)
            now = now_iso_utc()
            meta = ThreadMeta(
                thread_id=tid,
                title=clean_title,
                created_at=now,
                updated_at=now,
                archived=False,
                origin=clean_origin,
                source_node_ids=clean_sources,
                parent_thread_id=clean_parent,
            )
            self._threads[tid] = meta
            self._engines[tid] = PermanentThreadEngine(tdir, fold_tokens=self.fold_tokens)
            if activate:
                self.active_thread_id = tid
            self._save_index_unlocked()
            return meta

    def select_thread(self, thread_id: str) -> ThreadMeta:
        with self._lock:
            tid = self.resolve_thread_id(thread_id, allow_archived=False)
            self.active_thread_id = tid
            self._save_index_unlocked()
            return self._threads[tid]

    def update_thread(
        self,
        thread_id: str,
        *,
        title: str | None = None,
        archived: bool | None = None,
    ) -> ThreadMeta:
        with self._lock:
            tid = self.resolve_thread_id(thread_id, allow_archived=True)
            meta = self._threads[tid]
            if title is not None:
                clean = sanitize_thread_title(title, fallback="")
                if not clean:
                    raise ValueError("Thread title must not be empty.")
                meta.title = clean
            if archived is not None:
                meta.archived = bool(archived)
            meta.updated_at = now_iso_utc()
            if meta.archived and self.active_thread_id == tid:
                live = [m for m in self._threads.values() if not m.archived and m.thread_id != tid]
                if live:
                    live.sort(key=lambda m: m.updated_at, reverse=True)
                    self.active_thread_id = live[0].thread_id
                else:
                    fresh = self.create_thread(title=f"Thread {len(self._threads) + 1}", activate=True)
                    self.active_thread_id = fresh.thread_id
            self._save_index_unlocked()
            return meta

    def reset_thread(self, thread_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            tid = self.resolve_thread_id(thread_id, allow_archived=False)
            eng = self.get_engine(tid)
            for p in (eng.events_path, eng.graph_index_path, eng.timings_path):
                if p.is_file():
                    p.unlink()
            for d in (eng.topics_dir, eng.nodes_dir, eng.traces_dir, eng.state_dir / "snapshots"):
                if d.is_dir():
                    shutil.rmtree(d)
            tdir = self._safe_thread_dir(tid)
            fresh = PermanentThreadEngine(tdir, fold_tokens=self.fold_tokens)
            self._engines[tid] = fresh
            self._threads[tid].updated_at = now_iso_utc()
            self._save_index_unlocked()
            return fresh.metrics()

    def resolve_trace_path(self, rel_path: str, thread_id: str | None = None) -> Path:
        tid = self.resolve_thread_id(thread_id, allow_archived=True)
        tdir = self._safe_thread_dir(tid)
        traces_root = Path(os.path.realpath(tdir / "traces"))
        candidate = tdir / rel_path
        if candidate.is_symlink():
            raise PermissionError("Symlink trace paths are forbidden.")
        resolved = Path(os.path.realpath(candidate))
        if not _is_within(resolved, traces_root) or not resolved.is_file():
            raise FileNotFoundError("Trace file not found.")
        return resolved

    def list_threads(self, active_runs: ActiveRunRegistry | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows: list[dict[str, Any]] = []
            for tid, meta in self._threads.items():
                eng = self.get_engine(tid)
                item = meta.to_dict()
                item["turn_count"] = eng.turn_counter
                item["topic_count"] = sum(1 for n in eng.nodes.values() if n.index_visible)
                item["total_topic_count"] = len(eng.nodes)
                item["active_run_count"] = active_runs.active_count_for_thread(tid) if active_runs is not None else 0
                item["is_active"] = tid == self.active_thread_id
                rows.append(item)
            live = sorted([r for r in rows if not r["archived"]], key=lambda r: r["updated_at"], reverse=True)
            arch = sorted([r for r in rows if r["archived"]], key=lambda r: r["updated_at"], reverse=True)
            return live + arch
