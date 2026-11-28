"""Mechanical Structural Gates: Python AST, JS ES-Module, and Regex Hygiene Auditors.

Hard errors enforced by `audit_python_architecture` / `audit-code`:
  - Python modules: `0` syntax errors, `0` import cycles, `0` silent exception swallows,
    `0` single-use thin pass-through wrappers, `0` raw `os.replace` outside `fs_atomic.py`,
    and `0` cross-object private attribute accesses (`obj._attr` where `obj` is not `self`/`cls`).
  - Web JS modules under `<root>/web/` (when present): `0` ES-import cycles,
    `0` `localStorage`/`sessionStorage`, `0` `allow-same-origin`, `node --check` clean.
  - Non-blocking structural warnings: `giant_function`, `deep_nesting`, `hidden_mutable_global`.
"""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stratum.terrain import SKIP_DIRS

WRAPPER_SUFFIXES = ("Manager", "Service", "Helper", "Wrapper", "Facade", "Proxy", "Controller")
MUTABLE_CALL_NAMES = frozenset({"list", "dict", "set", "defaultdict", "OrderedDict", "Counter", "deque"})
CONTROL_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
if hasattr(ast, "Match"):
    CONTROL_NODES = (*CONTROL_NODES, ast.Match)

_JS_IMPORT_RE = re.compile(r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]""")
_JS_FORBIDDEN_STORAGE_RE = re.compile(r"\b(?:localStorage|sessionStorage)\b")
_PRIVATE_ACCESS_ALLOWED_OWNERS = frozenset({"self", "cls", "super"})


@dataclass
class GateViolation:
    rule: str
    severity: str  # "error" | "warning"
    location: str  # "rel/path.py:42" or "output"
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
        }


@dataclass
class CodeAuditReport:
    passed: bool
    arch_score: int
    files_scanned: int
    violations: list[GateViolation] = field(default_factory=list)
    import_cycles: list[list[str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "arch_score": self.arch_score,
            "files_scanned": self.files_scanned,
            "import_cycles": self.import_cycles,
            "violations": [v.to_dict() for v in self.violations],
        }


def run_regex_gate(
    text: str,
    *,
    must_match: list[str] | None = None,
    must_not_match: list[str] | None = None,
    forbid_em_dash: bool = True,
    location: str = "output",
) -> list[GateViolation]:
    """Deterministically enforce required and forbidden regex patterns on output text."""
    violations: list[GateViolation] = []
    body = text or ""
    if forbid_em_dash and "\u2014" in body:
        violations.append(
            GateViolation(
                rule="forbid_em_dash",
                severity="error",
                location=location,
                message="Output contains forbidden Unicode em dash (U+2014); use ASCII hyphens or short sentences.",
            )
        )
    for pat in (must_match or []):
        if pat and not re.search(pat, body, re.IGNORECASE | re.MULTILINE):
            violations.append(
                GateViolation(
                    rule="regex_must_match",
                    severity="error",
                    location=location,
                    message=f"Required output pattern missing: /{pat}/",
                )
            )
    for pat in (must_not_match or []):
        if pat and re.search(pat, body, re.IGNORECASE | re.MULTILINE):
            violations.append(
                GateViolation(
                    rule="regex_must_not_match",
                    severity="error",
                    location=location,
                    message=f"Forbidden output pattern matched: /{pat}/",
                )
            )
    return violations


def _module_name_for_file(root: Path, fp: Path) -> str:
    rel = fp.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else fp.stem


def _max_nesting_depth(node: ast.AST, current: int = 0) -> int:
    best = current
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        is_elif = (
            isinstance(node, ast.If)
            and len(node.orelse) == 1
            and child is node.orelse[0]
            and isinstance(child, ast.If)
        )
        next_depth = current if is_elif else (current + 1 if isinstance(child, CONTROL_NODES) else current)
        sub = _max_nesting_depth(child, next_depth)
        if sub > best:
            best = sub
    return best


def _is_silent_handler(handler: ast.ExceptHandler) -> bool:
    if not handler.body:
        return True
    meaningful = []
    for stmt in handler.body:
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value in (Ellipsis, None):
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value in (None, False, "", 0))
        ):
            continue
        meaningful.append(stmt)
    return len(meaningful) == 0


def _is_passthrough_method(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stmts = [
        s for s in fn.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(stmts) != 1:
        return False
    only = stmts[0]
    call_expr = only.value if isinstance(only, (ast.Return, ast.Expr)) else None
    if not isinstance(call_expr, ast.Call):
        return False
    func = call_expr.func
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Attribute) and isinstance(owner.value, ast.Name) and owner.value.id == "self":
            return True
    return isinstance(func, ast.Name)


def _is_thin_passthrough_class(cls_node: ast.ClassDef) -> bool:
    for dec in cls_node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "dataclass":
            return False
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and dec.func.id == "dataclass":
            return False
    for base in cls_node.bases:
        bname = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else "")
        if bname in ("Exception", "RuntimeError", "ValueError", "Protocol", "Enum", "IntEnum", "HTMLParser"):
            return False
    methods = [
        n for n in cls_node.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not (n.name.startswith("__") and n.name.endswith("__"))
    ]
    if not methods:
        return False
    passthrough_count = sum(1 for m in methods if _is_passthrough_method(m))
    return passthrough_count == len(methods) and (cls_node.name.endswith(WRAPPER_SUFFIXES) or len(methods) <= 3)


def _is_mutable_expr(value: ast.AST | None) -> bool:
    if value is None:
        return False
    if isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
        return True
    if isinstance(value, ast.Call):
        fn = value.func
        if isinstance(fn, ast.Name) and fn.id in MUTABLE_CALL_NAMES:
            return True
        if isinstance(fn, ast.Attribute) and fn.attr in MUTABLE_CALL_NAMES:
            return True
    return False


def _find_import_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Find canonical elementary cycles in an internal module import graph."""
    visited_global: set[str] = set()
    cycles_seen: set[tuple[str, ...]] = set()
    cycles: list[list[str]] = []

    for start in sorted(graph):
        if start in visited_global:
            continue
        stack: list[str] = []
        in_stack: dict[str, int] = {}

        def _dfs(node: str) -> None:
            visited_global.add(node)
            in_stack[node] = len(stack)
            stack.append(node)
            for nxt in sorted(graph.get(node, ())):
                if nxt not in graph:
                    continue
                if nxt in in_stack:
                    cyc = stack[in_stack[nxt] :]
                    min_idx = min(range(len(cyc)), key=lambda i: cyc[i])
                    canon = tuple(cyc[min_idx:] + cyc[:min_idx])
                    if canon not in cycles_seen:
                        cycles_seen.add(canon)
                        cycles.append(list(canon) + [canon[0]])
                elif nxt not in visited_global:
                    _dfs(nxt)
            stack.pop()
            in_stack.pop(node, None)

        _dfs(start)
    return cycles


def _collect_py_files(root: Path) -> tuple[Path, list[Path]]:
    if root.is_file() and root.suffix == ".py":
        return root.parent, [root]
    py_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                py_files.append(Path(dirpath) / fname)
    return root, py_files


def _resolve_import_target(
    current_mod: str,
    target: str,
    level: int,
    known_modules: set[str],
    pkg_name: str,
) -> str | None:
    if level > 0:
        cur_parts = current_mod.split(".")
        pkg_parts = cur_parts[:-level] if level <= len(cur_parts) else []
        cand = ".".join([*pkg_parts, target]) if target else ".".join(pkg_parts)
        return cand if cand in known_modules else None
    if target in known_modules:
        return target
    if pkg_name and target.startswith(f"{pkg_name}."):
        sub = target[len(pkg_name) + 1 :]
        if sub in known_modules:
            return sub
    return None


def _record_module_imports(
    cur_mod: str,
    tree: ast.Module,
    import_graph: dict[str, set[str]],
    known_modules: set[str],
    pkg_name: str,
) -> set[str]:
    imported_module_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_module_aliases.add(alias.asname or alias.name.split(".")[0])
                resolved = _resolve_import_target(cur_mod, alias.name, 0, known_modules, pkg_name)
                if resolved and resolved != cur_mod:
                    import_graph[cur_mod].add(resolved)
        elif isinstance(node, ast.ImportFrom):
            base_target = node.module or ""
            resolved = _resolve_import_target(cur_mod, base_target, node.level, known_modules, pkg_name)
            if resolved and resolved != cur_mod:
                import_graph[cur_mod].add(resolved)
            for alias in node.names:
                combined = f"{base_target}.{alias.name}" if base_target else alias.name
                res_sub = _resolve_import_target(cur_mod, combined, node.level, known_modules, pkg_name)
                if res_sub and res_sub != cur_mod:
                    import_graph[cur_mod].add(res_sub)
                    imported_module_aliases.add(alias.asname or alias.name)
    return imported_module_aliases


def _is_raw_os_replace_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    return (
        isinstance(fn, ast.Attribute)
        and fn.attr == "replace"
        and isinstance(fn.value, ast.Name)
        and fn.value.id == "os"
    )


def _is_cross_object_private_access(node: ast.AST, imported_mods: set[str]) -> bool:
    if not isinstance(node, ast.Attribute):
        return False
    if not node.attr.startswith("_") or node.attr.startswith("__"):
        return False
    val = node.value
    if isinstance(val, ast.Name):
        return val.id not in _PRIVATE_ACCESS_ALLOWED_OWNERS and val.id not in imported_mods
    if isinstance(val, ast.Call) and isinstance(val.func, ast.Name) and val.func.id == "super":
        return False
    return True


def _audit_single_module_ast(
    rel: str,
    tree: ast.Module,
    name_references: dict[str, int],
    *,
    imported_mods: set[str],
    max_function_lines: int,
    max_nesting_depth: int,
    enforce_atomic_io: bool,
) -> list[GateViolation]:
    out: list[GateViolation] = []
    for stmt in tree.body:
        targets = stmt.targets if isinstance(stmt, ast.Assign) else ([stmt.target] if isinstance(stmt, ast.AnnAssign) else [])
        val = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
        if not (targets and _is_mutable_expr(val)):
            continue
        for tgt in targets:
            if not isinstance(tgt, ast.Name):
                continue
            ident = tgt.id
            stripped = ident.lstrip("_")
            if (ident.startswith("__") and ident.endswith("__")) or (stripped and stripped.isupper()):
                continue
            out.append(GateViolation(
                rule="hidden_mutable_global",
                severity="warning",
                location=f"{rel}:{stmt.lineno}",
                message=f"Mutable module-level global `{ident}` should be encapsulated in an explicit state object or uppercase constant.",
            ))

    allow_os_replace = (not enforce_atomic_io) or rel.endswith("fs_atomic.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and _is_thin_passthrough_class(node):
            refs = name_references.get(node.name, 0)
            if refs <= 1 or node.name.endswith(WRAPPER_SUFFIXES):
                out.append(GateViolation(
                    rule="thin_passthrough_wrapper",
                    severity="error" if refs <= 1 else "warning",
                    location=f"{rel}:{node.lineno}",
                    message=f"Class `{node.name}` is a thin pass-through wrapper (references={refs}); inline or call the underlying target directly.",
                ))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (getattr(node, "end_lineno", node.lineno) or node.lineno) - node.lineno + 1
            depth = _max_nesting_depth(node, 0)
            if span > max_function_lines:
                out.append(GateViolation(
                    rule="giant_function",
                    severity="warning",
                    location=f"{rel}:{node.lineno}",
                    message=f"Function `{node.name}` is {span} lines (advisory {max_function_lines}); consider extracting cohesive pure helpers.",
                ))
            if depth > max_nesting_depth:
                out.append(GateViolation(
                    rule="deep_nesting",
                    severity="warning",
                    location=f"{rel}:{node.lineno}",
                    message=f"Function `{node.name}` has control-flow nesting depth {depth} (advisory {max_nesting_depth}); consider guard clauses.",
                ))
        elif isinstance(node, ast.ExceptHandler) and _is_silent_handler(node):
            exc_type = "bare except" if node.type is None else ast.unparse(node.type)
            out.append(GateViolation(
                rule="silent_exception_swallow",
                severity="error",
                location=f"{rel}:{node.lineno}",
                message=f"Silent exception swallow (`except {exc_type}:` does nothing or returns empty); log, handle specifically, or re-raise.",
            ))
        elif not allow_os_replace and _is_raw_os_replace_call(node):
            out.append(GateViolation(
                rule="raw_os_replace",
                severity="error",
                location=f"{rel}:{node.lineno}",
                message="Direct `os.replace` outside `fs_atomic.py`; use `atomic_write_bytes`/`atomic_write_text`/`atomic_write_json`.",
            ))
        elif _is_cross_object_private_access(node, imported_mods):
            out.append(GateViolation(
                rule="cross_object_private_access",
                severity="error",
                location=f"{rel}:{node.lineno}",
                message=f"Cross-object private attribute access `{ast.unparse(node)}`; promote to a public method or property.",
            ))
    return out


def _audit_web_assets(base_root: Path) -> tuple[list[GateViolation], list[list[str]]]:
    web_dir = base_root / "web"
    if not web_dir.is_dir():
        return [], []
    violations: list[GateViolation] = []
    js_files = sorted(web_dir.rglob("*.js"))
    js_graph: dict[str, set[str]] = {}
    node_bin = shutil.which("node")

    for jfp in js_files:
        rel = jfp.relative_to(base_root).as_posix()
        txt = jfp.read_text(encoding="utf-8", errors="replace")
        if _JS_FORBIDDEN_STORAGE_RE.search(txt):
            violations.append(GateViolation("js_forbidden_storage", "error", f"{rel}:1", f"Forbidden browser storage usage in `{rel}`."))
        if "allow-same-origin" in txt:
            violations.append(GateViolation("js_allow_same_origin", "error", f"{rel}:1", f"Forbidden `allow-same-origin` in `{rel}`."))
        deps: set[str] = set()
        for m in _JS_IMPORT_RE.finditer(txt):
            target = (jfp.parent / m.group(1)).resolve()
            if target.is_file() and web_dir.resolve() in target.parents:
                deps.add(target.relative_to(base_root).as_posix())
        js_graph[rel] = deps
        if node_bin:
            proc = subprocess.run([node_bin, "--check", str(jfp)], capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode != 0:
                err_txt = (proc.stderr or proc.stdout or "syntax error").strip()[:220]
                violations.append(GateViolation("js_syntax_error", "error", f"{rel}:1", f"`node --check` failed: {err_txt}"))

    js_cycles = _find_import_cycles(js_graph)
    for cyc in js_cycles:
        violations.append(GateViolation("js_cyclic_import", "error", f"{cyc[0]}:1", f"Cyclic JS ES-module import: {' -> '.join(cyc)}"))
    return violations, js_cycles


def audit_python_architecture(
    root_dir: Path | str,
    *,
    max_function_lines: int = 90,
    max_nesting_depth: int = 5,
) -> CodeAuditReport:
    """Deterministically audit Python modules (plus web JS when present) for structural defects."""
    root = Path(root_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Audit target not found: {root_dir}")

    base_root, py_files = _collect_py_files(root)
    trees: dict[Path, tuple[str, ast.Module]] = {}
    mod_to_file: dict[str, str] = {}
    violations: list[GateViolation] = []

    for fp in py_files:
        rel = fp.relative_to(base_root).as_posix()
        try:
            src_text = fp.read_text(encoding="utf-8")
            tree = ast.parse(src_text, filename=rel)
        except (OSError, SyntaxError) as exc:
            violations.append(GateViolation("syntax_error", "error", f"{rel}:1", f"Could not parse Python source: {exc}"))
            continue
        mod_name = _module_name_for_file(base_root, fp)
        trees[fp] = (rel, tree)
        mod_to_file[mod_name] = rel

    name_references: dict[str, int] = {}
    for _, (_, tree) in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                name_references[node.id] = name_references.get(node.id, 0) + 1
            elif isinstance(node, ast.Attribute):
                name_references[node.attr] = name_references.get(node.attr, 0) + 1

    known_modules = set(mod_to_file.keys())
    pkg_name = base_root.name if (base_root / "__init__.py").is_file() else ""
    import_graph: dict[str, set[str]] = {m: set() for m in mod_to_file}
    enforce_atomic_io = "fs_atomic" in known_modules

    for fp, (rel, tree) in trees.items():
        cur_mod = _module_name_for_file(base_root, fp)
        imported_mods = _record_module_imports(cur_mod, tree, import_graph, known_modules, pkg_name)
        violations.extend(
            _audit_single_module_ast(
                rel,
                tree,
                name_references,
                imported_mods=imported_mods,
                max_function_lines=max_function_lines,
                max_nesting_depth=max_nesting_depth,
                enforce_atomic_io=enforce_atomic_io,
            )
        )

    cycles = _find_import_cycles(import_graph)
    for cyc in cycles:
        violations.append(
            GateViolation("cyclic_import", "error", f"{mod_to_file.get(cyc[0], cyc[0])}:1", f"Cyclic module import detected: {' -> '.join(cyc)}")
        )

    web_violations, js_cycles = _audit_web_assets(base_root)
    violations.extend(web_violations)
    cycles.extend(js_cycles)

    score = max(0, min(100, 100 - sum(15 if v.severity == "error" else 7 for v in violations)))
    error_count = sum(1 for v in violations if v.severity == "error")
    return CodeAuditReport(
        passed=(error_count == 0 and score >= 70),
        arch_score=score,
        files_scanned=len(trees),
        violations=violations,
        import_cycles=cycles,
    )


audit_python_tree = audit_python_architecture

__all__ = [
    "CodeAuditReport",
    "GateViolation",
    "audit_python_architecture",
    "audit_python_tree",
    "run_regex_gate",
]
