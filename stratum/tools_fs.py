"""Path-jailed workspace file discovery, read/grep, and atomic leased write/edit mixin."""
from __future__ import annotations

import fnmatch
import hashlib
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Any

from stratum.approvals import compute_file_sha256
from stratum.contracts import TrustTier
from stratum.engine import emit_event
from stratum.git_ops import list_git_visible_files, load_stdlib_gitignore_rules, matches_gitignore_rules
from stratum.security import is_within_casefold as _is_within_casefold
from stratum.terrain import SKIP_DIRS
from stratum.tool_schemas import _IMMUTABLE_DIR_NAMES, _build_unified_diff
from stratum.workspaces import is_hard_blocked_path

logger = logging.getLogger(__name__)


class _ToolsFsMixin:
    """Jailed list_files, read_file, grep, write_file, and edit_file methods."""

    def _owning_root_for(self, resolved: Path) -> Path:
        ws_real = Path(os.path.realpath(str(self.root)))
        if _is_within_casefold(resolved, ws_real):
            return ws_real
        for mount in self.extra_mounts:
            mroot = Path(os.path.realpath(str(mount.path)))
            if _is_within_casefold(resolved, mroot):
                return mroot
        return ws_real

    def _safe_walk_file(self, fp: Path, owning_root: Path) -> tuple[Path, str] | None:
        try:
            if fp.is_symlink():
                link_real = Path(os.path.realpath(str(fp)))
                if not _is_within_casefold(link_real, owning_root):
                    return None
            resolved = Path(os.path.realpath(str(fp)))
            if not _is_within_casefold(resolved, owning_root):
                return None
            blocked, _reason = is_hard_blocked_path(resolved)
            if blocked:
                return None
            return resolved, self._rel(resolved)
        except (OSError, ValueError) as exc:
            logger.debug("Skipping unsafe or blocked walk file (%s): %s", fp, exc)
            return None

    def _prune_walk_dirs(self, dirpath: str, dirnames: list[str]) -> list[str]:
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS or d.lower() in _IMMUTABLE_DIR_NAMES:
                continue
            cand = Path(dirpath) / d
            if cand.is_symlink():
                continue
            kept.append(d)
        return kept

    def _walk_visible_files(self, base: Path, owning_root: Path, *, glob: str = "") -> list[tuple[Path, str]]:
        """Enumerate files under `base` honoring `.gitignore`, `SKIP_DIRS`, symlinks, and hard-blocks."""
        out: list[tuple[Path, str]] = []
        git_rels = list_git_visible_files(base) if base.is_dir() else None
        if git_rels is not None:
            for rel_sub in sorted(git_rels):
                parts = rel_sub.split("/")
                if any(seg in SKIP_DIRS or seg.lower() in _IMMUTABLE_DIR_NAMES for seg in parts[:-1]):
                    continue
                fname = parts[-1]
                if glob and not fnmatch.fnmatch(fname, glob):
                    continue
                checked = self._safe_walk_file(base / rel_sub, owning_root)
                if checked is not None:
                    out.append(checked)
            return out

        rules = load_stdlib_gitignore_rules(owning_root)
        for dirpath, dirnames, filenames in os.walk(base):
            rel_dir_path = Path(dirpath).relative_to(owning_root).as_posix()
            kept: list[str] = []
            for d in self._prune_walk_dirs(dirpath, dirnames):
                d_rel = d if rel_dir_path == "." else f"{rel_dir_path}/{d}"
                if rules and matches_gitignore_rules(d_rel, is_dir=True, rules=rules):
                    continue
                kept.append(d)
            dirnames[:] = kept
            for fname in sorted(filenames):
                if glob and not fnmatch.fnmatch(fname, glob):
                    continue
                f_rel = fname if rel_dir_path == "." else f"{rel_dir_path}/{fname}"
                if rules and matches_gitignore_rules(f_rel, is_dir=False, rules=rules):
                    continue
                checked = self._safe_walk_file(Path(dirpath) / fname, owning_root)
                if checked is not None:
                    out.append(checked)
        return out

    def list_files(self, path: str = ".", pattern: str = "", max_results: int = 200) -> str:
        base = self._jail_path(path)
        if not base.exists():
            raise FileNotFoundError(f"Path not found: {path}")
        self.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, f"list_files:{path}")
        if base.is_file():
            return self._rel(base)

        owning_root = self._owning_root_for(base)
        limit = max(1, min(max_results, 1000))
        results: list[str] = []
        truncated = False
        pat = pattern.strip()

        for resolved, rel in self._walk_visible_files(base, owning_root):
            fname = resolved.name
            if pat:
                has_glob = any(ch in pat for ch in "*?[]")
                if has_glob and not (fnmatch.fnmatch(fname, pat) or fnmatch.fnmatch(rel, pat)):
                    continue
                if not has_glob and pat.lower() not in rel.lower():
                    continue
            results.append(rel)
            if len(results) >= limit:
                truncated = True
                break

        header = f"Files ({len(results)}{'+' if truncated else ''}):"
        return header + ("\n" + "\n".join(results) if results else "\n(none)")

    def _record_ledger_sha(self, fp: Path, rel: str, ranges: list[str], sha: str) -> None:
        canon = os.path.realpath(str(fp))
        rp_ledger = getattr(self, "_realpath_ledger", None)
        if isinstance(rp_ledger, dict):
            rp_ledger[canon] = sha
        self.read_ledger[rel] = {"ranges": ranges, "sha256": sha, "realpath": canon}

    def _check_existing_occ(self, fp: Path, rel: str, *, verb: str, pre_sha: str = "") -> str | None:
        canon = os.path.realpath(str(fp))
        rp_ledger = getattr(self, "_realpath_ledger", None)
        expected_sha = (rp_ledger.get(canon) if isinstance(rp_ledger, dict) else "") or (self.read_ledger.get(rel) or {}).get("sha256", "")
        target_sha = expected_sha or pre_sha
        if not target_sha:
            return None
        occ_ok, _cur_sha = self.lease_manager.verify_occ(fp, expected_sha256=target_sha)
        if not occ_ok:
            return (
                f"STALE_FILE_CONTENT: `{rel}` changed on disk since last read. "
                f"Re-read the file before {verb}."
            )
        return None

    def read_file(self, path: str, start_line: int = 1, end_line: int = 250) -> tuple[str, bool, bool]:
        target = self._jail_path(path)
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        rel = self._rel(target)
        self.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, f"read_file:{rel}")
        sha = compute_file_sha256(target)
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        if total == 0:
            self._record_ledger_sha(target, rel, ["0-0"], sha)
            return f"{rel} (0 lines, empty file)", False, False

        s = max(1, start_line)
        e = min(total, max(s, end_line))
        if e - s + 1 > 400:
            e = s + 399

        repeated = self._is_repeated_read(rel, s, e)
        self._read_ranges.setdefault(rel, []).append((s, e))
        prev_ranges = list((self.read_ledger.get(rel) or {}).get("ranges", []))
        rng = f"{s}-{e}"
        if rng not in prev_ranges:
            prev_ranges.append(rng)
        self._record_ledger_sha(target, rel, prev_ranges, sha)

        rendered = [f"{idx}: {lines[idx - 1]}" for idx in range(s, e + 1)]
        body = f"FILE: {rel} (lines {s}-{e} of {total})\n" + "\n".join(rendered)
        if len(body) > self.max_output_chars:
            body = body[: self.max_output_chars] + "\n... [truncated]"
        return body, False, repeated

    def grep(self, pattern: str, path: str = ".", glob: str = "", max_matches: int = 80) -> str:
        base = self._jail_path(path)
        if not base.exists():
            raise FileNotFoundError(f"Path not found: {path}")
        self.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, f"grep:{path}")
        rx = re.compile(pattern)
        limit = max(1, min(max_matches, 300))
        matches: list[str] = []
        truncated = False

        owning_root = self._owning_root_for(base)
        files_to_scan = [(base, self._rel(base))] if base.is_file() else self._walk_visible_files(base, owning_root, glob=glob)

        for resolved, rel in files_to_scan:
            try:
                raw = resolved.read_bytes()
            except OSError as exc:
                logger.debug("Skipping unreadable file (%s): %s", resolved, exc)
                continue
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    matches.append(f"{rel}:{lineno}: {line[:240]}")
                    if len(matches) >= limit:
                        truncated = True
                        break
            if truncated:
                break

        if not matches:
            return f"No matches for /{pattern}/ in {path}"
        header = f"Matches ({len(matches)}{'+' if truncated else ''}) for /{pattern}/:"
        out = header + "\n" + "\n".join(matches)
        if len(out) > self.max_output_chars:
            out = out[: self.max_output_chars] + "\n... [truncated]"
        return out

    def write_file(self, path: str, content: str, overwrite: bool = False) -> str:
        fp, force_tier2 = self.assert_writable_path(path)
        rel = self._rel(fp)
        existed = fp.exists()
        if existed and not overwrite:
            raise FileExistsError(f"File already exists (pass overwrite=True): {path}")

        ok_lease, holder = self.lease_manager.acquire_write_lease(rel, node_id=self.node_id, node_title=self.node_title)
        if not ok_lease:
            emit_event(self.on_event, "lease_conflict", path=rel, holder=holder, node_id=self.node_id, node_title=self.node_title)
            holder_title = (holder or {}).get("node_title", "another task")
            return f"LEASE_CONFLICT: `{rel}` is currently being modified by `{holder_title}`.", True

        try:
            if existed:
                occ_err = self._check_existing_occ(fp, rel, verb="overwriting")
                if occ_err is not None:
                    return occ_err, True
            old_bytes = fp.read_bytes() if existed else b""
            old_sha = hashlib.sha256(old_bytes).hexdigest() if existed else ""
            old_text = old_bytes.decode("utf-8", errors="replace") if existed else ""
            diff_preview, changed_lines = _build_unified_diff(rel, old_text, content)
            denial = self._maybe_gate_write(rel, diff_preview, changed_lines, is_overwrite=existed, force_tier2=force_tier2)
            if denial is not None:
                return denial, True
            self._snapshot_file(fp, rel)
            if existed:
                post_gate_occ = self._check_existing_occ(fp, rel, verb="overwriting", pre_sha=old_sha)
                if post_gate_occ is not None:
                    return post_gate_occ, True
            fp.parent.mkdir(parents=True, exist_ok=True)
            new_bytes = content.encode("utf-8")
            tmp = fp.with_name(f".{fp.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
            tmp.write_bytes(new_bytes)
            os.replace(tmp, fp)

            self._read_ranges.pop(rel, None)
            new_sha = compute_file_sha256(fp)
            self._record_turn_snapshot(
                rel, existed_before=existed, before_bytes=old_bytes, before_sha=old_sha,
                after_bytes=new_bytes, after_sha=new_sha,
            )
            self._record_ledger_sha(fp, rel, [f"1-{max(1, len(content.splitlines()))}"], new_sha)
            self.edited_files.add(rel)
            self.changed_lines_total += changed_lines
            summary = f"OK: wrote {rel} ({len(content.splitlines())} lines, {len(content)} chars)"
            return (f"{summary}\n{diff_preview}" if diff_preview else summary), False
        finally:
            self.lease_manager.release_write_lease(rel, node_id=self.node_id)

    def edit_file(self, path: str, target: str, replacement: str) -> tuple[str, bool]:
        fp, force_tier2 = self.assert_writable_path(path)
        if not fp.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        if not target:
            raise ValueError("target string must be non-empty")
        rel = self._rel(fp)

        ok_lease, holder = self.lease_manager.acquire_write_lease(rel, node_id=self.node_id, node_title=self.node_title)
        if not ok_lease:
            emit_event(self.on_event, "lease_conflict", path=rel, holder=holder, node_id=self.node_id, node_title=self.node_title)
            holder_title = (holder or {}).get("node_title", "another task")
            return f"LEASE_CONFLICT: `{rel}` is currently being modified by `{holder_title}`.", True

        try:
            occ_err = self._check_existing_occ(fp, rel, verb="editing")
            if occ_err is not None:
                return occ_err, True
            old_bytes = fp.read_bytes()
            old_sha = hashlib.sha256(old_bytes).hexdigest()
            content = old_bytes.decode("utf-8")
            count = content.count(target)
            if count == 0:
                raise ValueError(f"target snippet not found in {rel}")
            if count > 1:
                raise ValueError(f"target snippet matched {count} times in {rel}; provide more surrounding context")

            updated = content.replace(target, replacement, 1)
            diff_preview, changed_lines = _build_unified_diff(rel, content, updated)
            denial = self._maybe_gate_write(rel, diff_preview, changed_lines, is_overwrite=False, force_tier2=force_tier2)
            if denial is not None:
                return denial, True
            self._snapshot_file(fp, rel)
            post_gate_occ = self._check_existing_occ(fp, rel, verb="editing", pre_sha=old_sha)
            if post_gate_occ is not None:
                return post_gate_occ, True
            new_bytes = updated.encode("utf-8")
            tmp = fp.with_name(f".{fp.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
            tmp.write_bytes(new_bytes)
            os.replace(tmp, fp)

            self._read_ranges.pop(rel, None)
            new_sha = compute_file_sha256(fp)
            self._record_turn_snapshot(
                rel, existed_before=True, before_bytes=old_bytes, before_sha=old_sha,
                after_bytes=new_bytes, after_sha=new_sha,
            )
            self._record_ledger_sha(fp, rel, [f"1-{max(1, len(updated.splitlines()))}"], new_sha)
            self.edited_files.add(rel)
            self.changed_lines_total += changed_lines
            summary = f"OK: edited {rel} (replaced {len(target.splitlines())} lines with {len(replacement.splitlines())} lines)"
            return (f"{summary}\n{diff_preview}" if diff_preview else summary), False
        finally:
            self.lease_manager.release_write_lease(rel, node_id=self.node_id)
