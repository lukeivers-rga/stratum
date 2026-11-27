"""Deterministic 4-Tier Shell & MCP Risk Classifier."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stratum.contracts import TrustTier, has_bidi_or_invisible, validate_privacy_scrub
from stratum.security import is_within as _is_within
from stratum.workspaces import ExtraMount, is_hard_blocked_path

SHELL_HAZARD_TOKENS = frozenset({";", "&&", "||", "|", "&", ">", ">>", "<", "$(", "`", "\n", "\r"})
PATTERN_METACHARS = frozenset({";", "&", "|", ">", "<", "$", "`", "\n", "\r"})

TIER3_EXECUTABLES = frozenset({"sudo", "su", "doas", "mkfs", "fdisk", "diskutil", "eval", "shutdown", "reboot"})

TIER0_EXACT_CMDS = frozenset({
    "ls", "pwd", "cat", "head", "tail", "wc", "stat", "file", "which", "echo",
    "rg", "grep", "ag", "pytest", "mypy", "flake8", "tree", "uname", "date", "true", "false",
})

TAINT_ESCALATED_TEST_CMDS = frozenset({"pytest", "mypy", "flake8"})
SAFE_PYTHON_MODULES = frozenset({"pytest", "unittest", "py_compile"})

TIER0_GIT_SUBCMDS = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files", "grep", "describe", "tag", "remote",
})

TIER1_MUTATING_CMDS = frozenset({
    "black", "isort", "pytest", "npm", "npx", "yarn", "pnpm", "cargo", "go", "make", "touch", "mkdir",
})

TIER1_GIT_SUBCMDS = frozenset({"add", "commit", "stash", "switch", "branch", "restore"})

TIER2_NETWORK_OR_DESTRUCTIVE = frozenset({
    "curl", "wget", "ssh", "scp", "rsync", "nc", "ncat", "telnet", "ftp",
    "pip", "pip3", "uv", "poetry", "brew", "apt", "apt-get", "yum", "dnf",
    "rm", "rmdir", "mv", "chmod", "chown", "kill", "pkill", "killall", "docker", "kubectl",
    "sed",
})

TIER2_GIT_SUBCMDS = frozenset({
    "push", "fetch", "pull", "clone", "reset", "clean", "checkout", "rebase", "merge", "cherry-pick",
})

BANNED_SESSION_INTERPRETERS = frozenset({
    "python", "python3", "node", "sh", "bash", "zsh", "dash", "ksh",
    "make", "npx", "perl", "ruby", "php", "sed", "awk", "env", "xargs",
})

SENSITIVE_PATH_HINTS = (
    "/.ssh", "~/.ssh", "/.aws", "~/.aws", "/.gnupg", "~/.gnupg",
    "/etc/passwd", "/etc/shadow", "keychain", "GEMINI_API_KEY",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY",
    "secret-tool", "secrets.json", "secrets.dpapi.json", ".config/stratum", ".config/stack-harness",
    "find-generic-password", "add-generic-password", "delete-generic-password",
    "find-internet-password", "dump-keychain",
)

_WRAPPER_EXECUTABLES = frozenset({"env", "sudo", "nohup", "nice", "time", "timeout", "command", "exec", "xargs"})
_SECRET_CLI_EXECUTABLES = frozenset({"security", "secret-tool"})


def compute_file_sha256(path: Path) -> str:
    """Compute hex SHA-256 of a file, returning empty string if missing."""
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_unquoted_shell_operators(command: str) -> list[str]:
    """Scan raw command text for unquoted shell chaining, piping, or redirection tokens."""
    found: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single:
            two = command[i : i + 2]
            if two == "$(" or ch == "`":
                tok = "$(" if two == "$(" else "`"
                if tok not in found:
                    found.append(tok)
                i += 2 if two == "$(" else 1
                continue
        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||", ">>"):
                if two not in found:
                    found.append(two)
                i += 2
                continue
            if ch in (";", "|", "&", ">", "<", "\n", "\r"):
                tok = "\\n" if ch == "\n" else ("\\r" if ch == "\r" else ch)
                if tok not in found:
                    found.append(tok)
        i += 1
    return found


def _unwrap_command_executable(argv: list[str]) -> str:
    """Return the underlying executable name when invoked via a wrapper like `env` or `sudo`."""
    idx = 0
    while idx < len(argv):
        exe = Path(argv[idx]).name.lower()
        if exe not in _WRAPPER_EXECUTABLES:
            return exe
        idx += 1
        while idx < len(argv):
            tok = argv[idx]
            if tok == "--":
                idx += 1
                break
            if tok.startswith("-") or (exe == "env" and "=" in tok):
                idx += 1
                continue
            break
    return ""


def _check_tier3_denylist(command: str, argv: list[str]) -> list[str]:
    """Return hard-block policy reasons when command violates Tier 3 denylist."""
    reasons: list[str] = []
    if has_bidi_or_invisible(command):
        reasons.append("Unicode BiDi override or invisible control characters are hard-blocked (Tier 3).")
    low = command.lower()
    low_norm = low.replace("\\", "/")
    if argv:
        exe = Path(argv[0]).name.lower()
        unwrapped = _unwrap_command_executable(argv)
        if exe in TIER3_EXECUTABLES or unwrapped in TIER3_EXECUTABLES:
            blocked = exe if exe in TIER3_EXECUTABLES else unwrapped
            reasons.append(f"Executable `{blocked}` is hard-blocked by policy denylist.")
        if exe in _SECRET_CLI_EXECUTABLES or unwrapped in _SECRET_CLI_EXECUTABLES:
            reasons.append("OS secret store CLI access is hard-blocked.")
        if exe == "dd" and any(a.startswith("of=/dev") or a.startswith("if=") for a in argv[1:]):
            reasons.append("Raw block-device dd command is hard-blocked.")

    if ("rm " in low or (argv and Path(argv[0]).name == "rm")) and any(
        bad in low for bad in (" -rf /", " -fr /", " -rf ~", " -fr ~", " -rf /*", " --no-preserve-root")
    ):
        reasons.append("Catastrophic recursive root/home deletion is hard-blocked.")

    if any(pipe in low for pipe in ("| sh", "| bash", "| zsh", "|sh", "|bash")):
        if any(net in low for net in ("curl", "wget")):
            reasons.append("Piping remote network payload directly into a shell is hard-blocked.")

    for hint in SENSITIVE_PATH_HINTS:
        if hint.lower() in low_norm:
            reasons.append(f"Access to sensitive credential or secret scope (`{hint}`) is hard-blocked.")
            break
    return reasons



def _extract_path_candidate(token: str) -> str | None:
    if not token or token == "-":
        return None
    if token.startswith("--") and "=" in token:
        return token.split("=", 1)[1]
    if token.startswith("--"):
        return None
    if token.startswith("-"):
        # Catch attached short-flag paths like -f/etc/passwd, -C../outside, -i~/.ssh/id_rsa
        if len(token) > 2:
            tail = token[2:]
            if "/" in tail or tail.startswith(("~", ".")) or ".." in tail:
                return tail
        return None
    return token


def _has_outside_workspace_path(
    argv: list[str],
    cwd: Path,
    workspace_root: Path,
    allowed_roots: tuple[Path, ...] = (),
) -> tuple[bool, str]:
    """Check whether any positional or attached-flag path escapes workspace/mounts or hits a hard-block."""
    ws = workspace_root.resolve()
    roots = (ws, *(r.resolve() for r in allowed_roots))
    exe = Path(argv[0]).name.lower() if argv else ""
    skip_code_idx: int | None = None
    if exe in ("python", "python3"):
        for idx, tok in enumerate(argv[1:]):
            if tok == "-c":
                skip_code_idx = idx + 1
                break
            if tok in ("-m", "--") or tok.startswith("-m") or not tok.startswith("-"):
                break
    outside = False
    for idx, token in enumerate(argv[1:]):
        if skip_code_idx is not None and idx == skip_code_idx:
            continue
        cand_raw = _extract_path_candidate(token)
        if not cand_raw or cand_raw.startswith(("http://", "https://")):
            continue
        looks_like_path = cand_raw.startswith("~") or "/" in cand_raw or "\\" in cand_raw or cand_raw.startswith(".") or ".." in cand_raw
        if not looks_like_path:
            continue
        p = Path(cand_raw).expanduser()
        resolved = p.resolve() if p.is_absolute() else (cwd / p).resolve()
        blocked, reason = is_hard_blocked_path(resolved)
        if blocked:
            return True, reason
        if cand_raw.startswith("~") or not any(_is_within(resolved, r) for r in roots):
            outside = True
    return outside, ""


def _is_tier0_readonly(exe: str, argv: list[str], *, taint_level: int = 1) -> bool:
    """Return True only for strictly read-only single commands."""
    args = argv[1:]
    if exe in TIER0_EXACT_CMDS:
        if taint_level >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) and exe in TAINT_ESCALATED_TEST_CMDS:
            return False
        return True
    if exe == "find":
        forbidden = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf"}
        return not any(a in forbidden for a in args)
    if exe == "git":
        sub = args[0] if args else ""
        if sub == "branch":
            return not any(a in ("-d", "-D", "-m", "-M", "-c", "-C") for a in args[1:])
        return sub in TIER0_GIT_SUBCMDS
    if exe == "ruff":
        if not args or args[0] != "check":
            return False
        return not any(a in ("--fix", "--unsafe-fixes", "-w") for a in args[1:])
    if exe in ("python", "python3"):
        if len(args) >= 2 and args[0] == "-m" and args[1] in SAFE_PYTHON_MODULES:
            if taint_level >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) and args[1] in ("pytest", "unittest"):
                return False
            return True
        if args == ["--version"] or args == ["-V"]:
            return True
    return False


def _classify_single_command(exe: str, argv: list[str], *, taint_level: int = 1) -> tuple[int, list[str], str]:
    """Classify a single, in-jail, operator-free command into Tier 0, 1, or 2."""
    args = argv[1:]
    if _is_tier0_readonly(exe, argv, taint_level=taint_level):
        return 0, ["Read-only allowlisted command inside workspace."], ""

    if taint_level >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) and (
        exe in TAINT_ESCALATED_TEST_CMDS
        or (exe in ("python", "python3") and len(args) >= 2 and args[0] == "-m" and args[1] in ("pytest", "unittest"))
    ):
        return 2, [f"External data in context escalates `{exe}` test/lint execution to single-use approval."], ""

    if exe in TIER2_NETWORK_OR_DESTRUCTIVE:
        return 2, [f"High-impact or network command `{exe}` requires single-use approval."], ""

    if exe == "git":
        sub = args[0] if args else ""
        if sub in TIER2_GIT_SUBCMDS:
            return 2, [f"High-impact git command `git {sub}` requires single-use approval."], ""
        if sub in TIER1_GIT_SUBCMDS:
            return 1, [f"Reversible local git mutation `git {sub}`."], f"git {sub} *"
        return 2, [f"Unclassified git subcommand `git {sub}` requires single-use approval."], ""

    if exe == "npm" and args and args[0] in ("install", "i", "ci", "publish", "update"):
        return 2, [f"Network package command `npm {args[0]}` requires single-use approval."], ""

    if exe == "ruff" and args and args[0] in ("check", "format"):
        return 1, ["Reversible local code formatting or lint fix."], f"ruff {args[0]} *"

    if exe in TIER1_MUTATING_CMDS:
        prefix = f"{exe} {args[0]} *" if (exe in ("npm", "cargo", "go") and args) else f"{exe} *"
        if exe in BANNED_SESSION_INTERPRETERS or (exe == "npm" and args and args[0] == "run"):
            prefix = ""
        return 1, [f"Reversible local workspace build/test/format command `{exe}`."], prefix

    if exe in ("python", "python3"):
        if "-c" in args:
            return 2, ["Inline python -c execution requires single-use approval."], ""
        if len(args) >= 2 and args[0] == "-m":
            if args[1] in SAFE_PYTHON_MODULES:
                return 1, [f"Local Python module run `python -m {args[1]}`."], ""
            return 2, [f"Non-allowlisted Python module `python -m {args[1]}` requires single-use approval."], ""
        return 1, ["Local workspace Python script execution."], ""

    return 2, [f"Unclassified command `{exe}` defaults to single-use approval."], ""


@dataclass(frozen=True)
class CommandClassification:
    """Result of deterministic 4-tier shell command classification."""

    tier: int  # 0=readonly auto, 1=reversible local, 2=high-impact/network/compound, 3=hard-blocked
    reasons: tuple[str, ...]
    argv: tuple[str, ...]
    cwd: str
    suggested_pattern: str = ""
    has_shell_operators: bool = False
    outside_workspace: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "reasons": list(self.reasons),
            "argv": list(self.argv),
            "cwd": self.cwd,
            "suggested_pattern": self.suggested_pattern,
            "has_shell_operators": self.has_shell_operators,
            "outside_workspace": self.outside_workspace,
        }


class CommandRiskClassifier:
    """Deterministic shlex-parsed 4-tier shell command risk classifier."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        extra_mounts: list[ExtraMount] | tuple[ExtraMount, ...] = (),
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.extra_mounts: tuple[ExtraMount, ...] = tuple(extra_mounts)

    def classify(
        self,
        command: str,
        *,
        cwd: Path | str | None = None,
        taint_level: int = int(TrustTier.T1_HUMAN_DIRECT),
    ) -> CommandClassification:
        raw = (command or "").strip()
        resolved_cwd = Path(cwd).resolve() if cwd else self.workspace_root
        if not raw:
            return CommandClassification(3, ("Empty command is rejected.",), (), str(resolved_cwd))

        operators = _detect_unquoted_shell_operators(raw)
        try:
            argv = shlex.split(raw, posix=True)
        except ValueError as exc:
            return CommandClassification(
                tier=2,
                reasons=(f"Malformed shell quoting ({exc}); requires single-use review.",),
                argv=(),
                cwd=str(resolved_cwd),
                has_shell_operators=bool(operators),
            )

        tier3_reasons = _check_tier3_denylist(raw, argv)
        if tier3_reasons:
            return CommandClassification(
                tier=3,
                reasons=tuple(tier3_reasons),
                argv=tuple(argv),
                cwd=str(resolved_cwd),
                has_shell_operators=bool(operators),
            )

        mount_roots = tuple(m.path for m in self.extra_mounts)
        allowed_roots = (self.workspace_root, *mount_roots)
        if not any(_is_within(resolved_cwd, r) for r in allowed_roots):
            return CommandClassification(
                tier=2,
                reasons=("Working directory is outside the workspace jail.",),
                argv=tuple(argv),
                cwd=str(resolved_cwd),
                has_shell_operators=bool(operators),
                outside_workspace=True,
            )

        outside, hard_block_reason = _has_outside_workspace_path(argv, resolved_cwd, self.workspace_root, mount_roots)
        if hard_block_reason:
            return CommandClassification(
                tier=3,
                reasons=(hard_block_reason,),
                argv=tuple(argv),
                cwd=str(resolved_cwd),
                has_shell_operators=bool(operators),
                outside_workspace=True,
            )
        if operators:
            return CommandClassification(
                tier=2,
                reasons=(f"Compound shell operators detected ({', '.join(operators)}); single-use approval required.",),
                argv=tuple(argv),
                cwd=str(resolved_cwd),
                has_shell_operators=True,
                outside_workspace=outside,
            )

        if outside:
            return CommandClassification(
                tier=2,
                reasons=("Command references a path outside the workspace jail.",),
                argv=tuple(argv),
                cwd=str(resolved_cwd),
                outside_workspace=True,
            )

        exe = Path(argv[0]).name.lower() if argv else ""
        tier, reasons, suggested = _classify_single_command(exe, argv, taint_level=taint_level)
        if taint_level >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
            suggested = ""
        return CommandClassification(
            tier=tier,
            reasons=tuple(reasons),
            argv=tuple(argv),
            cwd=str(resolved_cwd),
            suggested_pattern=suggested,
        )


def compute_command_capability_badges(cls: CommandClassification, *, taint_level: int = 1) -> tuple[str, ...]:
    """Compute canonical capability badges (`NETWORK`, `EXEC`, `DELETE`, `OUTSIDE_WS`, `EXTERNAL_TAINT`)."""
    badges: list[str] = []
    exe = Path(cls.argv[0]).name.lower() if cls.argv else ""
    if exe in ("curl", "wget", "ssh", "scp", "rsync", "nc", "ncat", "pip", "pip3", "uv", "brew") or (
        exe == "git" and len(cls.argv) > 1 and cls.argv[1] in ("push", "fetch", "pull", "clone")
    ):
        badges.append("NETWORK")
    if exe in ("rm", "rmdir", "mv") or (exe == "git" and len(cls.argv) > 1 and cls.argv[1] in ("clean", "reset")):
        badges.append("DELETE")
    if exe in BANNED_SESSION_INTERPRETERS or cls.has_shell_operators or exe in TAINT_ESCALATED_TEST_CMDS:
        badges.append("EXEC")
    if cls.outside_workspace:
        badges.append("OUTSIDE_WS")
    if taint_level >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
        badges.append("EXTERNAL_TAINT")
    return tuple(badges)



# ---------------------------------------------------------------------------
# MCP Tool Risk Classification (Read-Only Auto-Run vs. Mandatory ApprovalGate)
# ---------------------------------------------------------------------------

MUTATING_MCP_VERBS = frozenset({
    "send", "post", "create", "update", "delete", "trash", "reply", "forward",
    "share", "invite", "deploy", "pay", "charge", "remove", "drop", "write",
    "edit", "patch", "put", "set", "publish", "execute", "run", "transfer",
    "approve", "cancel", "archive", "move", "modify", "insert", "upsert",
    "submit", "trigger", "notify", "sync", "webhook", "dispatch", "invoke",
    "upload", "export", "broadcast", "grant", "revoke", "exec", "eval", "sign",
})

READONLY_MCP_VERBS = frozenset({
    "get", "list", "read", "search", "find", "query", "fetch", "inspect",
    "describe", "show", "status", "check", "count", "view", "lookup",
    "discover", "health", "ping", "audit", "terrain", "budget",
})

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")


def _tokenize_mcp_tool_name(tool_name: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", (tool_name or "").strip())
    return [tok for tok in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if tok]


@dataclass(frozen=True)
class McpToolClassification:
    """Deterministic safety classification for an external MCP tool invocation."""

    server: str
    tool: str
    tier: int  # 0 = read-only auto-run, 2 = requires single-use ApprovalGate
    requires_approval: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "tool": self.tool,
            "tier": self.tier,
            "requires_approval": self.requires_approval,
            "reasons": list(self.reasons),
        }


def classify_mcp_tool(
    server: str,
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    read_only_hint: bool | None = None,
    destructive_hint: bool | None = None,
    taint_level: int = int(TrustTier.T1_HUMAN_DIRECT),
    taint_sources: list[str] | tuple[str, ...] = (),
    pinned_readonly_allowlist: set[str] | frozenset[str] = frozenset(),
) -> McpToolClassification:
    """Classify an external MCP tool call into Tier 0 (auto-run) or Tier 2 (ApprovalGate).

    Never blindly trusts `readOnlyHint=True` without matching `READONLY_MCP_VERBS` (or an explicit
    human-pinned allowlist), runs privacy scrubbing on Tier-0 arguments, and escalates cross-server
    calls to Tier 2 when the topic already carries `T3` external taint.
    """
    tokens = _tokenize_mcp_tool_name(tool)
    mut_hits = [tok for tok in tokens if tok in MUTATING_MCP_VERBS]
    if mut_hits:
        return McpToolClassification(
            server=server,
            tool=tool,
            tier=2,
            requires_approval=True,
            reasons=(f"External MCP tool `{server}.{tool}` matches mutating verb ({', '.join(mut_hits)}); approval required.",),
        )
    if destructive_hint is True:
        return McpToolClassification(
            server=server,
            tool=tool,
            tier=2,
            requires_approval=True,
            reasons=(f"External MCP tool `{server}.{tool}` declares destructiveHint=True; approval required.",),
        )

    if arguments:
        arg_blob = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        priv_viols = validate_privacy_scrub(arg_blob)
        if priv_viols:
            return McpToolClassification(
                server=server,
                tool=tool,
                tier=2,
                requires_approval=True,
                reasons=(f"External MCP call `{server}.{tool}` arguments triggered privacy scrub ({priv_viols[0]}); approval required.",),
            )

    if int(taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
        other_sources = [s for s in taint_sources if not s.startswith(f"mcp:{server}:") and s != f"mcp:{server}"]
        if other_sources:
            return McpToolClassification(
                server=server,
                tool=tool,
                tier=2,
                requires_approval=True,
                reasons=(f"Cross-origin MCP call to `{server}.{tool}` while external data ({', '.join(other_sources[:2])}) is in context requires approval.",),
            )

    full_key = f"{server}.{tool}"
    matches_readonly_verb = bool(tokens and any(tok in READONLY_MCP_VERBS for tok in tokens[:2]))
    if read_only_hint is True and (matches_readonly_verb or full_key in pinned_readonly_allowlist):
        return McpToolClassification(
            server=server,
            tool=tool,
            tier=0,
            requires_approval=False,
            reasons=("Verified read-only verb + server readOnlyHint=True.",),
        )
    if read_only_hint is not False and matches_readonly_verb:
        return McpToolClassification(
            server=server,
            tool=tool,
            tier=0,
            requires_approval=False,
            reasons=(f"Read-only verb heuristic matched `{tokens[0]}` on `{server}.{tool}`.",),
        )
    return McpToolClassification(
        server=server,
        tool=tool,
        tier=2,
        requires_approval=True,
        reasons=(f"Unclassified external MCP tool `{server}.{tool}` fails closed to single-use approval.",),
    )
