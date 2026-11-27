"""Layered Global + Project Permissions with Anti-Trojan-Repo Narrowing-Only Enforcement.

Three layers (most-restrictive wins on Deny):
  1. Immutable Floor: Permanent Hard-Blocks + Tier-3 denylist (never overridable)
  2. Global Policy (`<config_dir>/permissions.json`): user's 3-option preset + custom deny/allow rules
  3. Project Policy (`<workspace>/.stratum/permissions.json`, `T2_WORKSPACE_UNTRUSTED`):
     - Narrowing rules (extra denies, stricter preset/edit_policy, denied tools, protected paths) apply silently.
     - Widening rules (looser preset/edit_policy, extra allow patterns, repo mounts, network) stay quarantined
       until the user explicitly trusts `(workspace_id, policy_sha256)`. Any later edit re-quarantines.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stratum.contracts import now_iso_utc
from stratum.workspaces import workspace_id_for_path

logger = logging.getLogger(__name__)
_PERMISSIONS_LOCK = threading.RLock()

PERMISSIONS_FILENAME = "permissions.json"
TRUSTED_PROJECTS_FILENAME = "trusted_projects.json"

PRESET_RANK: dict[str, int] = {
    "smart_guard": 0,
    "ask_all": 1,
    "read_only": 2,
}
PRESET_LABELS: dict[str, str] = {
    "smart_guard": "Smart Guard",
    "ask_all": "Ask Every Action",
    "read_only": "Read-Only",
}
PRESET_TO_EDIT_POLICY: dict[str, str] = {
    "smart_guard": "auto_workspace",
    "ask_all": "gate_all_writes",
    "read_only": "gate_all_writes",
}
EDIT_POLICY_RANK: dict[str, int] = {
    "auto_workspace": 0,
    "gate_large_or_overwrite": 1,
    "gate_all_writes": 2,
}
_RANK_TO_PRESET = {v: k for k, v in PRESET_RANK.items()}
_RANK_TO_EDIT_POLICY = {v: k for k, v in EDIT_POLICY_RANK.items()}
_PATTERN_METACHARS = frozenset({";", "|", "&", "`", "$", "(", ")", "<", ">", "\n", "\r"})
_BANNED_ALLOW_EXECUTABLES = frozenset({
    "python", "python3", "node", "sh", "bash", "zsh", "dash", "ksh",
    "make", "npx", "perl", "ruby", "php", "sed", "awk", "env", "xargs",
    "security", "secret-tool", "sudo", "su",
})
_FLOOR_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "floor:credentials",
        "source": "floor",
        "effect": "deny",
        "label": "Credential stores, keychains & browser profiles",
        "revocable": False,
    },
    {
        "id": "floor:harness_config",
        "source": "floor",
        "effect": "deny",
        "label": "Harness config, secrets, .env files & .git metadata",
        "revocable": False,
    },
)


def normalize_rule_pattern(pattern: str, *, effect: str = "deny") -> str:
    """Validate and normalize a command rule pattern."""
    cleaned = " ".join((pattern or "").strip().split())
    if not cleaned:
        raise ValueError("Rule pattern must not be empty.")
    if len(cleaned) > 160:
        raise ValueError("Rule pattern is too long.")
    if any(ch in cleaned for ch in _PATTERN_METACHARS):
        raise ValueError("Rule pattern must not contain shell operators or newlines.")
    if effect == "allow":
        first = Path(cleaned.split()[0]).name.lower()
        if first in _BANNED_ALLOW_EXECUTABLES:
            raise ValueError(f"Broad allow rule for `{first}` is forbidden.")
    return cleaned


def matches_command_pattern(argv: tuple[str, ...] | list[str], raw_cmd: str, patterns: tuple[str, ...] | list[str]) -> str | None:
    """Return the first matching rule pattern for a command, or None."""
    cmd_norm = " ".join(argv) if argv else " ".join((raw_cmd or "").strip().split())
    if not cmd_norm:
        return None
    for pat in patterns:
        if pat.endswith(" *"):
            prefix = pat[:-2]
            if cmd_norm == prefix or cmd_norm.startswith(prefix + " "):
                return pat
        elif "*" in pat or "?" in pat:
            if fnmatch.fnmatch(cmd_norm, pat):
                return pat
        elif cmd_norm == pat:
            return pat
    return None


@dataclass(frozen=True)
class EffectivePolicy:
    """Resolved 3-layer permission policy for the active workspace."""

    preset: str
    preset_label: str
    global_preset: str
    effective_edit_policy: str
    force_readonly: bool
    force_ask_all_commands: bool
    deny_patterns: tuple[str, ...]
    allow_patterns: tuple[str, ...]
    deny_tools: frozenset[str]
    protected_paths: tuple[str, ...]
    project_policy_present: bool
    project_trusted: bool
    pending_project_trust: dict[str, Any] | None
    rules: tuple[dict[str, Any], ...]
    disable_web_search: bool = False
    allow_sandboxed_python: bool = False

    def to_public_dict(self, *, sandbox_mode: str, sandbox_label: str) -> dict[str, Any]:
        return {
            "preset": self.preset,
            "preset_label": self.preset_label,
            "global_preset": self.global_preset,
            "global_preset_label": PRESET_LABELS.get(self.global_preset, self.global_preset),
            "effective_edit_policy": self.effective_edit_policy,
            "sandbox_mode": sandbox_mode,
            "sandbox_label": sandbox_label,
            "rules": list(self.rules),
            "project_policy_present": self.project_policy_present,
            "project_trusted": self.project_trusted,
            "pending_project_trust": self.pending_project_trust,
            "disable_web_search": self.disable_web_search,
            "allow_sandboxed_python": self.allow_sandboxed_python,
        }


def _safe_file_within(parent: Path, filename: str, *, create_dir: bool = False) -> Path | None:
    if create_dir:
        parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(parent, 0o700)
            except OSError as exc:
                logger.warning("Failed enforcing 0700 on permissions dir: %s", exc)
                return None
    if not parent.is_dir():
        return None
    target = parent / filename
    if target.is_symlink():
        return None
    parent_real = Path(os.path.realpath(str(parent)))
    target_real = Path(os.path.realpath(str(target)))
    if target_real != parent_real and parent_real not in target_real.parents:
        return None
    return target


def _atomic_write_json_0600(target: Path, payload: dict[str, Any]) -> None:
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as exc:
                logger.debug("Failed removing temp permissions file: %s", exc)
        raise


def _read_json_dict(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring unreadable permissions file %s: %s", path.name, exc)
        return {}


def _clean_pattern_list(raw_list: Any, *, effect: str) -> list[str]:
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for item in raw_list:
        if not isinstance(item, str):
            continue
        try:
            norm = normalize_rule_pattern(item, effect=effect)
        except ValueError as exc:
            logger.debug("Ignoring invalid %s rule pattern: %s", effect, exc)
            continue
        if norm not in out:
            out.append(norm)
    return out


def _resolve_project_policy_file(workspace_root: Path) -> Path | None:
    ws_real = Path(os.path.realpath(str(workspace_root)))
    sh_dir = workspace_root / ".stratum"
    candidates: list[Path] = []
    if sh_dir.exists() and not sh_dir.is_symlink() and sh_dir.is_dir():
        candidates.append(sh_dir / PERMISSIONS_FILENAME)
    candidates.append(workspace_root / PERMISSIONS_FILENAME)
    for pol_file in candidates:
        if not pol_file.exists() or pol_file.is_symlink() or not pol_file.is_file():
            continue
        pol_real = Path(os.path.realpath(str(pol_file)))
        if ws_real in pol_real.parents:
            return pol_file
    return None


def _read_project_policy(workspace_root: Path) -> tuple[dict[str, Any] | None, str]:
    """Read `<workspace>/.stratum/permissions.json` (or root `permissions.json`) strictly without symlinks."""
    pol_file = _resolve_project_policy_file(workspace_root)
    if pol_file is None:
        return None, ""
    try:
        raw_bytes = pol_file.read_bytes()
    except OSError as exc:
        logger.warning("Failed reading project permissions.json: %s", exc)
        return None, ""
    digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring invalid project permissions.json: %s", exc)
        return None, ""
    return (data if isinstance(data, dict) else None), digest


def _build_rules_list(
    g_denies: list[str],
    g_allows: list[str],
    p_denies: list[str],
    p_allows: list[str],
    session_allows: list[str] | tuple[str, ...],
) -> tuple[dict[str, Any], ...]:
    rules: list[dict[str, Any]] = list(_FLOOR_RULES)
    for pat in g_denies:
        rules.append({"id": f"global:deny:{pat}", "source": "global", "effect": "deny", "pattern": pat, "label": pat, "revocable": True})
    for pat in g_allows:
        rules.append({"id": f"global:allow:{pat}", "source": "global", "effect": "allow", "pattern": pat, "label": pat, "revocable": True})
    for pat in p_denies:
        rules.append({"id": f"project:deny:{pat}", "source": "project", "effect": "deny", "pattern": pat, "label": pat, "revocable": False})
    for pat in p_allows:
        rules.append({"id": f"project:allow:{pat}", "source": "project", "effect": "allow", "pattern": pat, "label": pat, "revocable": False})
    for pat in session_allows:
        rules.append({"id": f"session:allow:{pat}", "source": "session", "effect": "allow", "pattern": pat, "label": pat, "revocable": True})
    return tuple(rules)


class PermissionPolicyStore:
    """Manages global permissions, project trust records, and 3-layer effective policy evaluation."""

    def __init__(self, config_dir: Path | str, *, persist: bool = True) -> None:
        self.config_dir = Path(config_dir).expanduser().resolve()
        self.persist = bool(persist)
        self._global: dict[str, Any] = {
            "preset": "smart_guard",
            "deny_patterns": [],
            "allow_patterns": [],
        }
        self._trusted: dict[str, dict[str, str]] = {}
        if self.persist:
            self._load()

    def _load(self) -> None:
        with _PERMISSIONS_LOCK:
            gdata = _read_json_dict(_safe_file_within(self.config_dir, PERMISSIONS_FILENAME, create_dir=False))
            preset = str(gdata.get("preset") or "smart_guard").strip()
            if preset not in PRESET_RANK:
                preset = "smart_guard"
            self._global = {
                "preset": preset,
                "deny_patterns": _clean_pattern_list(gdata.get("deny_patterns"), effect="deny"),
                "allow_patterns": _clean_pattern_list(gdata.get("allow_patterns"), effect="allow"),
            }
            tdata = _read_json_dict(_safe_file_within(self.config_dir, TRUSTED_PROJECTS_FILENAME, create_dir=False))
            projs = tdata.get("projects")
            if isinstance(projs, dict):
                self._trusted = {
                    str(k): {
                        "policy_sha256": str(v.get("policy_sha256") or ""),
                        "global_preset": str(v.get("global_preset") or ""),
                        "decision": str(v.get("decision") or "restrict"),
                        "updated_at": str(v.get("updated_at") or ""),
                    }
                    for k, v in projs.items()
                    if isinstance(v, dict)
                }

    def _save_global(self) -> None:
        if not self.persist:
            return
        target = _safe_file_within(self.config_dir, PERMISSIONS_FILENAME, create_dir=True)
        if target is None:
            raise RuntimeError("Refusing to write permissions.json to unsafe path.")
        _atomic_write_json_0600(target, {**self._global, "updated_at": now_iso_utc()})

    def _save_trusted(self) -> None:
        if not self.persist:
            return
        target = _safe_file_within(self.config_dir, TRUSTED_PROJECTS_FILENAME, create_dir=True)
        if target is None:
            raise RuntimeError("Refusing to write trusted_projects.json to unsafe path.")
        _atomic_write_json_0600(target, {"projects": self._trusted, "updated_at": now_iso_utc()})

    def set_preset(self, preset: str) -> str:
        clean = (preset or "").strip().lower()
        if clean not in PRESET_RANK:
            raise ValueError("Preset must be one of: smart_guard, ask_all, read_only.")
        with _PERMISSIONS_LOCK:
            self._global["preset"] = clean
            self._save_global()
            return clean

    def add_global_rule(self, *, effect: str, pattern: str) -> str:
        eff = (effect or "").strip().lower()
        if eff not in ("deny", "allow"):
            raise ValueError("Rule effect must be `deny` or `allow`.")
        norm = normalize_rule_pattern(pattern, effect=eff)
        key = "deny_patterns" if eff == "deny" else "allow_patterns"
        with _PERMISSIONS_LOCK:
            cur = list(self._global[key])
            if norm not in cur:
                cur.append(norm)
            self._global[key] = cur
            self._save_global()
            return norm

    def remove_global_rule(self, rule_id: str) -> bool:
        parts = (rule_id or "").split(":", 2)
        if len(parts) != 3 or parts[0] != "global" or parts[1] not in ("deny", "allow"):
            return False
        key = "deny_patterns" if parts[1] == "deny" else "allow_patterns"
        pat = parts[2]
        with _PERMISSIONS_LOCK:
            cur = list(self._global[key])
            if pat not in cur:
                return False
            cur.remove(pat)
            self._global[key] = cur
            self._save_global()
            return True

    def record_project_trust(self, workspace_root: Path, *, decision: str, policy_sha256: str) -> None:
        dec = (decision or "").strip().lower()
        if dec not in ("trust", "restrict"):
            raise ValueError("Decision must be `trust` or `restrict`.")
        _proj_data, live_sha = _read_project_policy(workspace_root)
        if not live_sha:
            raise ValueError("No project permissions file found in this workspace.")
        req_sha = (policy_sha256 or "").strip()
        if dec == "trust" and not req_sha:
            raise ValueError("Project policy SHA-256 is required to trust project rules.")
        if req_sha and req_sha != live_sha:
            raise ValueError("Project permissions file changed on disk; review the updated rules first.")
        wid = workspace_id_for_path(workspace_root)
        with _PERMISSIONS_LOCK:
            self._trusted[wid] = {
                "policy_sha256": live_sha,
                "global_preset": str(self._global["preset"]),
                "decision": dec,
                "updated_at": now_iso_utc(),
            }
            self._save_trusted()

    def _collect_widenings(
        self,
        proj: dict[str, Any],
        global_preset: str,
        global_edit: str,
    ) -> tuple[list[str], list[str], str | None, str | None]:
        widenings: list[str] = []
        proj_allows = _clean_pattern_list(proj.get("allow_patterns"), effect="allow")
        for pat in proj_allows:
            widenings.append(f"Allow shell pattern: {pat}")

        req_preset = str(proj.get("preset") or "").strip().lower()
        looser_preset: str | None = None
        if req_preset in PRESET_RANK and PRESET_RANK[req_preset] < PRESET_RANK[global_preset]:
            looser_preset = req_preset
            widenings.append(f"Relax safety preset from {PRESET_LABELS[global_preset]} to {PRESET_LABELS[req_preset]}")

        req_edit = str(proj.get("edit_policy") or "").strip()
        looser_edit: str | None = None
        if req_edit in EDIT_POLICY_RANK and EDIT_POLICY_RANK[req_edit] < EDIT_POLICY_RANK[global_edit]:
            looser_edit = req_edit
            widenings.append(f"Relax file edit policy from {global_edit} to {req_edit}")

        if proj.get("extra_mounts"):
            widenings.append("Request extra mounted folders (ignored unless added manually)")
        if bool(proj.get("allow_network", False)):
            widenings.append("Request outbound network access (requires per-command approval)")
        if bool(proj.get("allow_sandboxed_python", False)):
            widenings.append("Allow auto-running offline OS-sandboxed Python scripts inside this workspace")
        return widenings, proj_allows, looser_preset, looser_edit

    def _evaluate_project_layer(
        self,
        workspace_root: Path,
        *,
        g_preset: str,
        g_edit: str,
        trust_rec: dict[str, str],
    ) -> dict[str, Any]:
        eff_preset_rank = PRESET_RANK[g_preset]
        eff_edit_rank = EDIT_POLICY_RANK[g_edit]
        out: dict[str, Any] = {
            "present": False, "trusted": False, "pending": None,
            "denies": [], "allows": [], "deny_tools": set(), "protected": [],
            "disable_web_search": False, "allow_sandboxed_python": False,
            "preset_rank": eff_preset_rank, "edit_rank": eff_edit_rank,
        }
        proj, proj_sha = _read_project_policy(workspace_root)
        if proj is None:
            return out
        out["present"] = True
        out["denies"] = _clean_pattern_list(proj.get("deny_patterns"), effect="deny")
        raw_dt = proj.get("deny_tools")
        if isinstance(raw_dt, list):
            out["deny_tools"] = {str(t).strip() for t in raw_dt if isinstance(t, str) and str(t).strip()}
        if bool(proj.get("disable_web_search", False)):
            out["disable_web_search"] = True
            out["deny_tools"].add("web_search")
        raw_pp = proj.get("protected_paths")
        if isinstance(raw_pp, list):
            out["protected"] = [str(p).strip() for p in raw_pp if isinstance(p, str) and str(p).strip()]

        req_preset = str(proj.get("preset") or "").strip().lower()
        if req_preset in PRESET_RANK and PRESET_RANK[req_preset] > eff_preset_rank:
            eff_preset_rank = PRESET_RANK[req_preset]
            eff_edit_rank = max(eff_edit_rank, EDIT_POLICY_RANK[PRESET_TO_EDIT_POLICY[req_preset]])
        req_edit = str(proj.get("edit_policy") or "").strip()
        if req_edit in EDIT_POLICY_RANK and EDIT_POLICY_RANK[req_edit] > eff_edit_rank:
            eff_edit_rank = EDIT_POLICY_RANK[req_edit]

        widenings, proj_allows, looser_preset, looser_edit = self._collect_widenings(proj, g_preset, g_edit)
        saved_preset = str(trust_rec.get("global_preset") or "")
        same_sha = bool(trust_rec and trust_rec.get("policy_sha256") == proj_sha)
        same_scope = same_sha and (not saved_preset or PRESET_RANK.get(g_preset, 0) <= PRESET_RANK.get(saved_preset, 0))
        if widenings:
            if same_scope and trust_rec.get("decision") == "trust":
                out["trusted"] = True
                out["allows"] = proj_allows
                out["allow_sandboxed_python"] = bool(proj.get("allow_sandboxed_python", False))
                if looser_preset is not None:
                    eff_preset_rank = PRESET_RANK[looser_preset]
                if looser_edit is not None:
                    eff_edit_rank = EDIT_POLICY_RANK[looser_edit]
            elif not (same_sha and trust_rec.get("decision") == "restrict"):
                out["pending"] = {
                    "policy_sha256": proj_sha,
                    "workspace_name": workspace_root.name or "workspace",
                    "requested_widenings": widenings,
                }
        out["preset_rank"] = eff_preset_rank
        out["edit_rank"] = eff_edit_rank
        return out

    def evaluate(
        self,
        workspace_root: Path,
        *,
        session_allow_patterns: list[str] | tuple[str, ...] = (),
    ) -> EffectivePolicy:
        """Evaluate 3-layer effective policy for `workspace_root` (narrowing auto-applies; widening quarantined)."""
        with _PERMISSIONS_LOCK:
            g_preset = str(self._global["preset"])
            g_denies = list(self._global["deny_patterns"])
            g_allows = list(self._global["allow_patterns"])
            wid = workspace_id_for_path(workspace_root)
            trust_rec = dict(self._trusted.get(wid) or {})

        g_edit = PRESET_TO_EDIT_POLICY[g_preset]
        proj_res = self._evaluate_project_layer(workspace_root, g_preset=g_preset, g_edit=g_edit, trust_rec=trust_rec)
        eff_preset = _RANK_TO_PRESET[proj_res["preset_rank"]]
        eff_edit = _RANK_TO_EDIT_POLICY[proj_res["edit_rank"]]
        all_denies = tuple(dict.fromkeys(g_denies + proj_res["denies"]))
        all_allows = tuple(dict.fromkeys(g_allows + proj_res["allows"]))
        rules = _build_rules_list(g_denies, g_allows, proj_res["denies"], proj_res["allows"], session_allow_patterns)

        return EffectivePolicy(
            preset=eff_preset,
            preset_label=PRESET_LABELS[eff_preset],
            global_preset=g_preset,
            effective_edit_policy=eff_edit,
            force_readonly=(eff_preset == "read_only"),
            force_ask_all_commands=(eff_preset == "ask_all"),
            deny_patterns=all_denies,
            allow_patterns=all_allows,
            deny_tools=frozenset(proj_res["deny_tools"]),
            protected_paths=tuple(proj_res["protected"]),
            project_policy_present=bool(proj_res["present"]),
            project_trusted=bool(proj_res["trusted"]),
            pending_project_trust=proj_res["pending"],
            rules=rules,
            disable_web_search=bool(proj_res["disable_web_search"]),
            allow_sandboxed_python=bool(proj_res["allow_sandboxed_python"]),
        )


__all__ = [
    "EDIT_POLICY_RANK",
    "EffectivePolicy",
    "PERMISSIONS_FILENAME",
    "PRESET_LABELS",
    "PRESET_RANK",
    "PermissionPolicyStore",
    "TRUSTED_PROJECTS_FILENAME",
    "matches_command_pattern",
    "normalize_rule_pattern",
]
