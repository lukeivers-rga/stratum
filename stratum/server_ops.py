"""Workspace, permissions, memory, search/export, stack compile, and snapshot mixin."""
from __future__ import annotations

import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any

from stratum.approvals import compute_file_sha256
from stratum.compose import list_second_opinion_lenses
from stratum.contracts import TrustTier
from stratum.engine import BudgetLedger
from stratum.fold_physics import get_model_context_window
from stratum.git_ops import list_git_visible_files
from stratum.search_export import (
    aggregate_usage_history,
    build_thread_export_payload,
    render_thread_export_markdown,
    safe_export_filename,
)
from stratum.security import (
    is_within as _is_within,
    is_within_casefold as _is_within_casefold,
    scrub_secrets,
    strip_bidi_and_control,
)
from stratum.server_preview import (
    _load_workspace_domain_stack,
    _render_runtime_surface_block,
    is_secret_relpath,
)
from stratum.server_runtime import _package_version
from stratum.skills import lint_skills
from stratum.stack_notes import dispatch_attach_artifact, is_note_stale_on_disk
from stratum.stacks import PackRegistry, ScarStore
from stratum.terrain import SKIP_DIRS
from stratum.workspaces import is_hard_blocked_path, mounts_fingerprint

logger = logging.getLogger(__name__)


class _ServerOpsMixin:
    """State operations for workspaces, permissions, git, memory, search, export, and state snapshots."""

    def switch_workspace(self, *, workspace_id: str = "", path: str = "") -> dict[str, Any]:
        target: Path
        if workspace_id.strip():
            rec = self.workspace_registry.get_by_id(workspace_id.strip())
            if rec is None:
                raise KeyError(f"Unknown workspace id: {workspace_id!r}")
            target = self.workspace_registry.validate_workspace_path(rec.path, must_exist=True)
        else:
            target = self.workspace_registry.validate_workspace_path(path, must_exist=True)
        with self.state_lock:
            if self.active_runs.list_active():
                raise RuntimeError("ACTIVE_RUNS_CONFLICT: Wait for active runs to finish before switching workspaces.")
            self._activate_workspace(target, initial=False)
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def create_workspace(self, raw_path: str) -> dict[str, Any]:
        with self.state_lock:
            if self.active_runs.list_active():
                raise RuntimeError("ACTIVE_RUNS_CONFLICT: Wait for active runs to finish before creating and switching workspaces.")
            created = self.workspace_registry.create_workspace_dir(raw_path)
            self._activate_workspace(created, initial=False)
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def mutate_mounts(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action") or "add").strip().lower()
        if action == "add":
            self.workspace_registry.add_mount(
                self.workspace_root,
                str(body.get("path") or ""),
                mode=str(body.get("mode") or "ro"),
                alias=str(body.get("alias") or ""),
            )
        elif action == "remove":
            self.workspace_registry.remove_mount(self.workspace_root, str(body.get("alias") or ""))
        else:
            raise ValueError("Mount action must be `add` or `remove`.")
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def mutate_permissions(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action") or "revoke").strip().lower()
        if action == "clear":
            self.approval_gate.permissions.clear()
        elif action == "revoke":
            self.approval_gate.permissions.revoke(str(body.get("pattern") or ""))
        elif action == "set_preset":
            self.policy_store.set_preset(str(body.get("preset") or ""))
        elif action == "add_rule":
            self.policy_store.add_global_rule(
                effect=str(body.get("effect") or "deny"),
                pattern=str(body.get("pattern") or ""),
            )
        elif action == "remove_rule":
            rid = str(body.get("rule_id") or "").strip()
            if rid.startswith("floor:") or rid.startswith("project:"):
                raise PermissionError("Floor and project-defined rules cannot be removed here.")
            if rid.startswith("session:allow:"):
                self.approval_gate.permissions.revoke(rid[len("session:allow:"):])
            elif not self.policy_store.remove_global_rule(rid):
                raise KeyError(f"Rule not found: {rid!r}")
        else:
            raise ValueError(f"Unsupported permissions action: {action!r}")
        return {
            "status": "ok",
            "patterns": self.approval_gate.permissions.list_patterns(),
            "policy": self.policy_snapshot(),
            "state": self.snapshot_state(),
        }

    def trust_project_policy(self, body: dict[str, Any]) -> dict[str, Any]:
        self.policy_store.record_project_trust(
            self.workspace_root,
            decision=str(body.get("decision") or ""),
            policy_sha256=str(body.get("policy_sha256") or ""),
        )
        return {"status": "ok", "policy": self.policy_snapshot(), "state": self.snapshot_state()}

    def search_workspace(self, query: str, *, limit: int = 20) -> dict[str, Any]:
        return self.search_index.search(self.thread_store, query, limit=limit)

    def usage_history(self) -> dict[str, Any]:
        with self.state_lock:
            cap_val = float(self.global_cap_usd)
        return aggregate_usage_history(
            self.ledger_path,
            global_cap_usd=cap_val,
            thread_store=self.thread_store,
        )

    def export_thread(self, thread_id: str, *, fmt: str = "md") -> tuple[bytes, str, str]:
        clean_fmt = (fmt or "md").strip().lower()
        if clean_fmt not in ("md", "json"):
            raise ValueError("Query param 'format' must be 'md' or 'json'.")
        payload, title = build_thread_export_payload(
            self.thread_store,
            thread_id,
            workspace_name=self.workspace_root.name,
            version=_package_version(),
        )
        fname = safe_export_filename(payload["thread"]["thread_id"], title, clean_fmt)
        if clean_fmt == "json":
            return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8", fname
        return render_thread_export_markdown(payload).encode("utf-8"), "text/markdown; charset=utf-8", fname

    def timeline_page(
        self,
        *,
        thread_id: str | None = None,
        before_turn: int | None = None,
        around_turn: int | None = None,
        limit: int = 80,
    ) -> dict[str, Any]:
        resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
        eng = self.thread_store.get_engine(resolved_tid)
        eff_lim = max(1, min(200, int(limit)))
        with self.state_lock:
            all_ev = [ev.to_dict() for ev in eng.events]
        total = len(all_ev)
        if around_turn is not None:
            idx = next((i for i, e in enumerate(all_ev) if int(e.get("turn_id") or 0) == around_turn), None)
            if idx is None:
                page = all_ev[-eff_lim:]
            else:
                half = eff_lim // 2
                start = max(0, min(max(0, total - eff_lim), idx - half))
                page = all_ev[start : start + eff_lim]
            has_more = bool(page) and int(page[0].get("turn_id") or 0) > int(all_ev[0].get("turn_id") or 0)
        else:
            filtered = [e for e in all_ev if int(e.get("turn_id") or 0) < before_turn] if before_turn is not None else all_ev
            page = filtered[-eff_lim:] if len(filtered) > eff_lim else filtered
            has_more = len(filtered) > len(page)
        oldest_turn = int(page[0].get("turn_id") or 0) if page else None
        return {
            "thread_id": resolved_tid, "events": page, "has_more": has_more,
            "oldest_turn": oldest_turn, "total": total,
        }

    def memory_snapshot(
        self,
        *,
        thread_id: str | None = None,
        node_id: str | None = None,
        include_history: bool = False,
    ) -> dict[str, Any]:
        attached_ids: list[str] = []
        try:
            resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
            eng = self.thread_store.get_engine(resolved_tid)
            with self.state_lock:
                if node_id and node_id in eng.nodes:
                    attached_ids = list(eng.nodes[node_id].attached_note_ids)
                else:
                    for nd in eng.nodes.values():
                        attached_ids.extend(nd.attached_note_ids)
        except (KeyError, ValueError, PermissionError) as exc:
            logger.debug("Using workspace-level memory snapshot without topic filter: %s", exc)
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        return self.memory_store.list_memory_snapshot(
            attached_note_ids=list(dict.fromkeys(attached_ids)),
            include_history=include_history,
            stale_checker=lambda rec: is_note_stale_on_disk(rec, self.workspace_root, extra_mounts=mounts),
        )

    def memory_history(self, *, memory_id: str = "", subject_key: str = "", note_id: str = "") -> dict[str, Any]:
        return self.memory_store.get_history(memory_id=memory_id, subject_key=subject_key, note_id=note_id)

    def attach_memory_artifact(self, body: dict[str, Any]) -> dict[str, Any]:
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        note = dispatch_attach_artifact(
            self.memory_store,
            self.workspace_root,
            body,
            extra_mounts=mounts,
            offline=self.effective_offline(),
        )
        nid = str(note.get("note_id") or "")
        attached_ids: list[str] = [nid] if nid else []
        req_tid = str(body.get("thread_id") or "").strip() or None
        req_nid = str(body.get("node_id") or "").strip() or None
        if body.get("pin_to_topic", True) and nid:
            tid = self.thread_store.resolve_thread_id(req_tid, allow_archived=False)
            eng = self.thread_store.get_engine(tid)
            with self.state_lock:
                node = eng.nodes.get(req_nid) if req_nid else None
                if node is not None:
                    if nid not in node.attached_note_ids:
                        node.attached_note_ids.append(nid)
                    prov = int(note.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE)))
                    if prov >= int(TrustTier.T2_LOCAL_WORKSPACE):
                        node.escalate_taint(TrustTier(prov), f"attached_note:{nid}")
                    eng._save_topic(node)  # noqa: SLF001
                    attached_ids = list(node.attached_note_ids)
        return {
            "status": "ok",
            "note": note,
            "attached_note_ids": attached_ids,
            "memory": self.memory_snapshot(thread_id=req_tid, node_id=req_nid),
        }

    def forget_memory(self, body: dict[str, Any]) -> dict[str, Any]:
        mode = str(body.get("mode") or "forget_memory").strip().lower()
        target_kind = str(body.get("target_kind") or "").strip().lower()
        target_id = str(body.get("target_id") or "").strip()
        label = str(body.get("label") or "").strip()
        req_tid = str(body.get("thread_id") or "").strip()
        if not target_kind or not target_id:
            raise ValueError("Fields 'target_kind' and 'target_id' are required.")
        if mode == "hard_redact":
            self._assert_no_active_runs_for_mutation()
        res = self.memory_store.forget_target(
            mode=mode, target_kind=target_kind, target_id=target_id, label=label, thread_id=req_tid,
        )
        redacted_turns = 0
        is_hard = res["mode"] == "hard_redact"
        affected_turns = list(res.get("affected_turns") or [])
        scrub_terms = list(res.get("scrub_terms") or [])
        for meta in self.thread_store.list_threads(self.active_runs):
            tid = str(meta["thread_id"])
            eng = self.thread_store.get_engine(tid)
            redacted_turns += eng.scrub_forgotten_spans(
                affected_turns=affected_turns,
                scrub_terms=scrub_terms,
                thread_id=tid,
                hard_redact=is_hard,
                note_id=target_id if target_kind == "note" else "",
            )
        if is_hard or int(res.get("removed_count") or 0) > 0:
            self.search_index.invalidate_all()
        return {
            "status": "ok",
            "mode": res["mode"],
            "removed_count": int(res["removed_count"]),
            "redacted_turns": redacted_turns,
            "memory": self.memory_snapshot(thread_id=req_tid or None),
            "state": self.snapshot_state(thread_id=req_tid or None),
        }

    def mutate_memory_item(self, body: dict[str, Any]) -> dict[str, Any]:
        item = self.memory_store.mutate_item(
            action=str(body.get("action") or ""),
            record_table=str(body.get("record_table") or ""),
            record_id=str(body.get("record_id") or ""),
            text=str(body.get("text") or ""),
            title=str(body.get("title") or ""),
            due_at=body.get("due_at"),
        )
        return {
            "status": "ok",
            "item": item,
            "memory": self.memory_snapshot(thread_id=body.get("thread_id")),
        }

    def _cached_packs(self) -> tuple[list[Any], list[dict[str, Any]]]:
        sig_items: list[tuple[str, int, int]] = []
        if self.packs_dir.is_dir():
            for fp in sorted(self.packs_dir.glob("*.json")):
                try:
                    st = fp.stat()
                    sig_items.append((fp.name, st.st_mtime_ns, st.st_size))
                except OSError as exc:
                    logger.debug("Skipping unreadable pack file %s: %s", fp.name, exc)
        sig = tuple(sig_items)
        cached = self._packs_cache
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2]
        packs = PackRegistry(self.packs_dir).list_packs()
        summary = [
            {"slug": p.slug, "title": p.title, "domain": p.domain, "status": p.status, "use_count": p.use_count, "keywords": list(p.keywords[:8])}
            for p in packs
        ]
        self._packs_cache = (sig, packs, summary)
        return packs, summary

    def _cached_skills_summary(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        sig_items: list[Any] = []
        for sdir in (self.skills_dir, self.state_dir / "skills"):
            if sdir.is_dir():
                for fp in sorted(sdir.glob("*.json")):
                    try:
                        st = fp.stat()
                        sig_items.append((str(fp), st.st_mtime_ns, st.st_size))
                    except OSError as exc:
                        logger.debug("Skipping unreadable skill file %s: %s", fp.name, exc)
        sig = tuple(sig_items)
        cached = self._skills_cache
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2]
        skills_objs = self.skill_registry.list_skills()
        skills_list = [s.to_dict() for s in skills_objs]
        skills_lint = lint_skills(skills_objs)
        self._skills_cache = (sig, skills_list, skills_lint)
        return skills_list, skills_lint

    def _cached_file_sha256(self, fp: Path) -> str:
        if not fp.is_file():
            return ""
        try:
            st = fp.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError as exc:
            logger.debug("Skipping unreadable remembered file %s: %s", fp.name, exc)
            return ""
        key = str(fp)
        hit = self._file_sha_cache.get(key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        digest = compute_file_sha256(fp)
        self._file_sha_cache[key] = (sig, digest)
        return digest

    def compile_active_stack(self, pack_slug: str | None = None, *, tools_mode: str = "full") -> dict[str, Any]:
        packs, _ = self._cached_packs()
        slug = (pack_slug or self.active_pack_slug or "permanent_ops").strip()
        pack = next((p for p in packs if p.slug == slug), None) or (packs[0] if packs else None)
        if pack is None:
            return {
                "pack_slug": "none", "est_system_tokens": 0, "est_total_prefix_tokens": 0,
                "est_real_prefix_tokens": 0, "cache_floor_met": False, "est_cached_on_small_turn2": 0,
                "active_persona": self.prompt_loader.active_persona_slug(), "persona_register": "stakes_calibrated",
                "zone_a": "", "zone_b": "", "zone_c": "", "scars_included": 0,
                "system_instruction": "", "terrain_snapshot_id": "",
            }

        scar_store = ScarStore(self.scars_path) if self.scars_path.is_file() else None
        surface_block = _render_runtime_surface_block(self.workspace_root.name, offline=self.effective_offline())
        taste_block = (
            self.taste_profile.render_zone_a_block()
            if (pack.slug == "ui_repellor" and self.taste_profile.is_configured())
            else ""
        )
        domain_stack_file, domain_stack_block = _load_workspace_domain_stack(self.workspace_root)
        extra_zone_a = "\n\n".join(p for p in (surface_block, taste_block, domain_stack_block) if p and p.strip())
        mounts_key = mounts_fingerprint(self.workspace_registry.get_mounts(self.workspace_root))
        compiled = self.prefix_cache.get_or_compile(
            pack=pack,
            tools_mode=tools_mode,
            scar_store=scar_store,
            extra_zone_a_block=extra_zone_a,
            mounts_key=mounts_key,
        )
        return {
            "pack_slug": compiled.pack_slug,
            "pack_title": pack.title,
            "domain_stack_file": domain_stack_file,
            "est_system_tokens": compiled.est_system_tokens,
            "est_total_prefix_tokens": compiled.est_total_prefix_tokens,
            "est_real_prefix_tokens": compiled.est_real_prefix_tokens,
            "cache_floor_met": compiled.cache_floor_met,
            "est_cached_on_small_turn2": compiled.est_cached_on_small_turn2,
            "active_persona": compiled.active_persona,
            "persona_register": compiled.persona_register,
            "scars_included": compiled.scars_included,
            "terrain_snapshot_id": compiled.terrain_snapshot_id,
            "prefix_key": list(compiled.prefix_key),
            "zone_a": compiled.zone_a,
            "zone_b": compiled.zone_b,
            "zone_c": compiled.zone_c,
            "system_instruction": compiled.system_instruction,
        }

    def snapshot_prompts_payload(self, *, include_content: bool = True) -> dict[str, Any]:
        payload = self.prompt_loader.snapshot_prompts(include_content=include_content)
        compiled = self.compile_active_stack()
        payload["cache_floor_met"] = compiled.get("cache_floor_met", False)
        payload["est_real_prefix_tokens"] = compiled.get("est_real_prefix_tokens", 0)
        payload["est_cached_on_small_turn2"] = compiled.get("est_cached_on_small_turn2", 0)
        return payload

    def _serialize_node_memory(self, node: Any) -> dict[str, Any]:
        files_remembered: list[dict[str, Any]] = []
        for rel, meta in sorted(node.read_ledger.items()):
            fp = (self.workspace_root / rel).resolve()
            saved_sha = str(meta.get("sha256", ""))
            cur_sha = self._cached_file_sha256(fp) if _is_within(fp, self.workspace_root) else ""
            files_remembered.append({
                "path": rel,
                "ranges": list(meta.get("ranges", [])),
                "stale_on_disk": bool(saved_sha and cur_sha and saved_sha != cur_sha),
            })
        taint_int = int(getattr(node, "taint_level", TrustTier.T1_HUMAN_DIRECT))
        taint_lbl = getattr(getattr(node, "taint_level", TrustTier.T1_HUMAN_DIRECT), "name", "T1_HUMAN_DIRECT")
        taint_srcs = list(getattr(node, "taint_sources", []))
        return {
            "node_id": node.node_id,
            "topic_id": node.node_id,
            "title": node.title,
            "parent_ids": list(node.parent_ids),
            "relation": node.relation,
            "status": node.status,
            "visibility": node.visibility,
            "index_visible": node.index_visible,
            "pinned_to_index": node.pinned_to_index,
            "needs_refold": bool(node.needs_refold),
            "unresolved_conflicts": list(node.unresolved_conflicts),
            "taint_crossing_notice": node.taint_crossing_notice,
            "turn_count": node.turn_count,
            "fold_count": node.fold_count,
            "est_active_tokens": node.est_active_tokens(),
            "taint_level": taint_int,
            "taint_label": taint_lbl,
            "taint_sources": taint_srcs,
            "is_external_tainted": taint_int >= int(TrustTier.T3_EXTERNAL_UNTRUSTED),
            "pinned_facts": list(node.pinned_facts),
            "pinned_constraints": [c.to_dict() for c in node.pinned_constraints],
            "files_remembered": files_remembered,
            "modified_files": list(node.modified_files),
            "checkpoints": list(node.checkpoints[-5:]),
            "checkpoints_count": len(node.checkpoints),
            "attached_note_ids": list(getattr(node, "attached_note_ids", [])),
            "domain_scope": str(getattr(node, "domain_scope", "general") or "general"),
            "keywords": list(node.keywords[:10]),
            "last_updated": node.last_active_at,
        }

    def snapshot_state(
        self,
        *,
        pack_slug: str | None = None,
        thread_id: str | None = None,
        timeline_limit: int = 80,
    ) -> dict[str, Any]:
        resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
        eng = self.thread_store.get_engine(resolved_tid)
        eff_tlim = max(1, min(500, int(timeline_limit)))
        with self.state_lock:
            nodes_out = [
                self._serialize_node_memory(n)
                for n in sorted(eng.nodes.values(), key=lambda x: x.last_active_at, reverse=True)
            ]
            active_tid = nodes_out[0]["node_id"] if nodes_out else "general"
            all_events = [ev.to_dict() for ev in eng.events]
            timeline_total = len(all_events)
            timeline = all_events[-eff_tlim:] if timeline_total > eff_tlim else all_events
            timeline_has_more = timeline_total > len(timeline)
            timeline_oldest_turn = int(timeline[0].get("turn_id") or 0) if timeline else None
            bridge_md = eng.build_cross_topic_bridge(active_tid)
            thread_metrics = eng.metrics()
            pinned = list(eng.pinned_constraints)
            taste_on = self.taste_profile.is_configured()
            taste_dict, taste_zone_a = {**self.taste_profile.to_dict(), "enabled": taste_on}, (self.taste_profile.render_zone_a_block() if taste_on else "")
            last_turn = dict(self.last_turn_metrics)
            profile_dict = self.profile_stack.to_dict()
            recent_timings = eng.load_recent_timings(limit=20)

        _, packs_list = self._cached_packs()
        skills_list, skills_lint = self._cached_skills_summary()
        compiled = self.compile_active_stack(pack_slug=pack_slug)
        compiled_public = {k: v for k, v in compiled.items() if k != "system_instruction"}
        prompts_summary = self.prompt_loader.snapshot_prompts(include_content=False)

        ledger = BudgetLedger(self.ledger_path, global_cap_usd=self.global_cap_usd)
        budget_info = ledger.status()
        budget_info["ledger_path"] = Path(budget_info["ledger_path"]).name
        mcp_snap = self.mcp_registry.status_snapshot()
        if self.unloaded_workspace_mcp_notice:
            mcp_snap["workspace_notice"] = self.unloaded_workspace_mcp_notice

        return {
            "workspace_name": self.workspace_root.name,
            "workspace": self.workspace_snapshot(),
            "model": self.model,
            "context_window": get_model_context_window(self.model, self.provider),
            "offline": self.effective_offline(),
            "max_steps": self.max_steps,
            "domain_stack_file": str(compiled.get("domain_stack_file") or ""),
            "preview_token": self.preview_token,
            "api_key": self.check_api_key_status(),
            "onboarding": self.onboarding_status(),
            "policy": self.policy_snapshot(),
            "git_summary": self.git_summary(),
            "active_thread_id": self.thread_store.active_thread_id,
            "thread_id": resolved_tid,
            "threads": self.thread_store.list_threads(self.active_runs),
            "lenses": list_second_opinion_lenses(),
            "timeline": timeline,
            "timeline_total": timeline_total,
            "timeline_has_more": timeline_has_more,
            "timeline_oldest_turn": timeline_oldest_turn,
            "memory_counts": self.memory_store.memory_counts(),
            "topics": nodes_out,
            "nodes": nodes_out,
            "active_runs": self.active_runs.list_active(),
            "pending_approvals": self.approval_gate.list_pending(),
            "permissions": self.approval_gate.permissions.list_patterns(),
            "pinned_constraints": pinned,
            "bridge_markdown": bridge_md,
            "metrics": thread_metrics,
            "last_turn_metrics": last_turn,
            "last_timings": recent_timings[-1] if recent_timings else None,
            "recent_timings": recent_timings,
            "stack": compiled_public,
            "prompts": prompts_summary,
            "terrain_snapshot_id": self.prefix_cache.terrain_snapshot_id,
            "packs": packs_list,
            "skills": skills_list,
            "skills_lint": skills_lint,
            "profile": profile_dict,
            "mcp": mcp_snap,
            "budget": budget_info,
            "taste": taste_dict,
            "taste_zone_a": taste_zone_a,
            "ui_state": self.get_ui_state(),
            "update_available": self.get_update_available(),
        }

    def get_ui_state(self) -> dict[str, Any]:
        """Read bounded zero-web-storage UI state (`theme` + per-thread unsent `drafts`)."""
        ui_path = self.state_dir / "ui_state.json"
        if not ui_path.is_file() or ui_path.is_symlink():
            return {"theme": "", "drafts": {}}
        try:
            raw = json.loads(ui_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Ignoring unreadable ui_state.json: %s", exc)
            return {"theme": "", "drafts": {}}
        if not isinstance(raw, dict):
            return {"theme": "", "drafts": {}}
        theme = str(raw.get("theme") or "").strip().lower()
        theme = theme if theme in ("", "graphite", "paper") else ""
        raw_drafts = raw.get("drafts") if isinstance(raw.get("drafts"), dict) else {}
        drafts = {k.strip()[:64]: v[:32000] for k, v in list(raw_drafts.items())[:32] if isinstance(k, str) and k.strip() and isinstance(v, str) and v}
        return {"theme": theme, "drafts": drafts}

    def update_ui_state(self, body: dict[str, Any]) -> dict[str, Any]:
        """Atomically update persisted UI theme and/or unsent per-thread draft (0 web storage)."""
        with self.state_lock:
            cur = self.get_ui_state()
            if "theme" in body:
                t_val = str(body.get("theme") or "").strip().lower()
                if t_val not in ("", "graphite", "paper"):
                    raise ValueError("Field 'theme' must be 'graphite', 'paper', or empty.")
                cur["theme"] = t_val
            if "draft" in body or "thread_id" in body:
                tid = str(body.get("thread_id") or self.active_thread_id or "main").strip()[:64]
                raw_draft = body.get("draft")
                if raw_draft is None or not str(raw_draft).strip():
                    cur["drafts"].pop(tid, None)
                else:
                    cur["drafts"][tid] = scrub_secrets(strip_bidi_and_control(str(raw_draft)))[:32000]
                    while len(cur["drafts"]) > 32:
                        oldest = next(iter(cur["drafts"]))
                        if oldest == tid:
                            break
                        cur["drafts"].pop(oldest, None)
            self.state_dir.mkdir(parents=True, exist_ok=True)
            ui_path = self.state_dir / "ui_state.json"
            tmp = ui_path.with_name(f".ui_state.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
            payload = (json.dumps(cur, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            os.replace(tmp, ui_path)
            return {"ui_state": cur}

    def list_workspace_files(self, *, query: str = "", limit: int = 50) -> dict[str, Any]:
        """Return jailed, hard-block-filtered relative workspace file paths for the attachment picker."""
        ws_real = Path(os.path.realpath(str(self.workspace_root)))
        q_low, cap, out = (query or "").strip().lower(), max(1, min(200, int(limit))), []
        git_files = list_git_visible_files(ws_real)
        if git_files is not None:
            candidates = [(ws_real / rel, rel) for rel in git_files]
        else:
            candidates = []
            for dirpath, dirnames, filenames in os.walk(ws_real):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
                candidates.extend((Path(dirpath) / fn, (Path(dirpath) / fn).relative_to(ws_real).as_posix()) for fn in sorted(filenames))
        for fp, rel in candidates:
            if (q_low and q_low not in rel.lower()) or is_secret_relpath(rel) or fp.is_symlink() or not fp.is_file():
                continue
            real_fp = Path(os.path.realpath(str(fp)))
            if not _is_within_casefold(real_fp, ws_real) or is_hard_blocked_path(real_fp)[0]:
                continue
            out.append(rel)
            if len(out) >= cap:
                break
        return {"files": out}

    def reset_thread(self, *, thread_id: str | None = None) -> dict[str, Any]:
        with self.state_lock:
            self.last_turn_metrics = {}
            return self.thread_store.reset_thread(thread_id)
