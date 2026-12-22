"""Code quality checks for Moat submissions (dimension C, 15 points).

C1 (3) function length       — every def/async def in ``moat/**`` <= 70 lines
C2 (2) module length         — every ``moat/**/*.py`` <= 800 lines
C3 (2) control-flow nesting  — every function <= 5 nested compound levels
C4 (3) exception hygiene     — no bare except, no swallow-only broad handlers
C5 (3) public API docs/types — public defs/methods have docstrings + annotations
C6 (2) no global mutable state — no ``global``; module-level mutable literals use UPPER_CASE names
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

MAX_FUNCTION_LINES = 70
MAX_MODULE_LINES = 800
MAX_NESTING = 5

_NESTED = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)
_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _py_files(submission_dir: Path) -> list[tuple[str, Path]]:
    vig = submission_dir / "moat"
    if not vig.is_dir():
        return []
    files: list[tuple[str, Path]] = []
    for path in sorted(vig.rglob("*.py")):
        rel = path.relative_to(submission_dir).as_posix()
        if "__pycache__" in rel.split("/"):
            continue
        files.append((rel, path))
    return files


def _parse_all(submission_dir: Path) -> tuple[list[tuple[str, str, ast.Module]], list[str]]:
    parsed: list[tuple[str, str, ast.Module]] = []
    errors: list[str] = []
    for rel, path in _py_files(submission_dir):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            errors.append(f"{rel}: {type(exc).__name__}: {exc}")
            continue
        parsed.append((rel, source, tree))
    return parsed, errors


def _function_depth(node: ast.AST) -> int:
    """Return the maximum compound-statement nesting inside a function body."""

    def walk(current: ast.AST, level: int) -> int:
        best = level
        for child in ast.iter_child_nodes(current):
            if isinstance(child, _SCOPE_NODES):
                continue
            if isinstance(child, ast.If):
                best = max(best, depth_if(child, level))
            elif isinstance(child, _NESTED):
                best = max(best, walk(child, level + 1))
            else:
                best = max(best, walk(child, level))
        return best

    def depth_if(node: ast.If, level: int) -> int:
        best = level + 1
        for stmt in node.body:
            best = max(best, walk(stmt, level + 1))
        for stmt in node.orelse:
            if isinstance(stmt, ast.If):
                best = max(best, depth_if(stmt, level))
            else:
                best = max(best, walk(stmt, level + 1))
        return best

    return walk(node, 0)


def _handler_is_swallow_only(handler: ast.ExceptHandler) -> bool:
    body = handler.body
    if handler.type is not None:
        names = []
        if isinstance(handler.type, ast.Name):
            names = [handler.type.id]
        elif isinstance(handler.type, ast.Tuple):
            names = [elt.id for elt in handler.type.elts if isinstance(elt, ast.Name)]
        if not any(name in {"Exception", "BaseException"} for name in names):
            return False
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return isinstance(stmt.value.value, (str, type(Ellipsis)))
    return False


def _check_c4(parsed: list[tuple[str, str, ast.Module]]) -> list[str]:
    bad: list[str] = []
    for rel, _source, tree in parsed:
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if node.type is None:
                bad.append(f"{rel}:{node.lineno}: bare except")
            elif _handler_is_swallow_only(node):
                bad.append(f"{rel}:{node.lineno}: swallow-only broad except")
    return bad


def _is_upper_name(name: str) -> bool:
    if name.startswith("__") and name.endswith("__"):
        return True  # dunder constants such as __all__
    stripped = name.lstrip("_")
    return bool(stripped) and stripped.isupper()


def _public_defs(tree: ast.Module) -> list[ast.AST]:
    """Collect public module-level functions/classes and public methods."""
    found: list[ast.AST] = []

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not child.name.startswith("_"):
                    found.append(child)
            elif isinstance(child, ast.ClassDef):
                if not child.name.startswith("_"):
                    found.append(child)
                visit(child)
            elif isinstance(child, (ast.If, ast.Try, ast.With)):
                visit(child)

    visit(tree)
    return found


def _check_c5(parsed: list[tuple[str, str, ast.Module]]) -> list[str]:
    bad: list[str] = []
    for rel, _source, tree in parsed:
        for node in _public_defs(tree):
            name = getattr(node, "name", "?")
            if not ast.get_docstring(node):
                bad.append(f"{rel}:{getattr(node, 'lineno', 0)}: {name} missing docstring")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                positional = list(args.posonlyargs) + list(args.args)
                all_args = positional + list(args.kwonlyargs)
                for index, arg in enumerate(all_args):
                    if index == 0 and arg.arg in {"self", "cls"}:
                        continue
                    if arg.annotation is None:
                        bad.append(f"{rel}:{node.lineno}: {name} parameter {arg.arg!r} missing annotation")
                if node.returns is None:
                    bad.append(f"{rel}:{node.lineno}: {name} missing return annotation")
    return bad


def _check_c6(parsed: list[tuple[str, str, ast.Module]]) -> list[str]:
    bad: list[str] = []
    mutable = (ast.Dict, ast.List, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)
    for rel, _source, tree in parsed:
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                bad.append(f"{rel}:{node.lineno}: global statement for {', '.join(node.names)}")
        for stmt in tree.body:
            targets: list[ast.AST] = []
            value: ast.AST | None = None
            if isinstance(stmt, ast.Assign):
                targets = list(stmt.targets)
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets = [stmt.target]
                value = stmt.value
            if value is None or not isinstance(value, mutable):
                continue
            for target in targets:
                if isinstance(target, ast.Name) and not _is_upper_name(target.id):
                    bad.append(f"{rel}:{stmt.lineno}: mutable module-level {target.id!r} must be UPPER_CASE")
    return bad


def run_quality_checks(submission_dir: str | Path) -> dict[str, Any]:
    """Run C1-C6 and return per-item results plus the 15-point score."""
    root = Path(submission_dir)
    parsed, errors = _parse_all(root)
    if errors or not parsed:
        items = {
            key: {"ok": False, "points": 0, "max": max_points, "detail": errors or ["no moat/**/*.py found"]}
            for key, max_points in [
                ("C1_function_length", 3),
                ("C2_module_length", 2),
                ("C3_nesting", 2),
                ("C4_exception_hygiene", 3),
                ("C5_public_api_docs_types", 3),
                ("C6_no_global_mutable_state", 2),
            ]
        }
        return {"points": 0, "max": 15, "ok": False, "items": items, "errors": errors}

    # C1: function length
    long_funcs: list[str] = []
    longest = 0
    for rel, _source, tree in parsed:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                length = (node.end_lineno or node.lineno) - node.lineno + 1
                longest = max(longest, length)
                if length > MAX_FUNCTION_LINES:
                    long_funcs.append(f"{rel}:{node.lineno}: {node.name} has {length} lines")

    # C2: module length
    long_modules: list[str] = []
    longest_module = 0
    for rel, source, _tree in parsed:
        line_count = source.count("\n") + (0 if source.endswith("\n") else 1)
        longest_module = max(longest_module, line_count)
        if line_count > MAX_MODULE_LINES:
            long_modules.append(f"{rel}: {line_count} lines")

    # C3: nesting
    deep: list[str] = []
    max_depth = 0
    for rel, _source, tree in parsed:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                depth = _function_depth(node)
                max_depth = max(max_depth, depth)
                if depth > MAX_NESTING:
                    deep.append(f"{rel}:{node.lineno}: {node.name} nesting depth {depth}")

    c4_bad = _check_c4(parsed)
    c5_bad = _check_c5(parsed)
    c6_bad = _check_c6(parsed)

    def item(ok: bool, points: int, max_points: int, detail: list[str], ok_detail: str) -> dict[str, Any]:
        return {"ok": ok, "points": points if ok else 0, "max": max_points, "detail": detail if not ok else [ok_detail]}

    items = {
        "C1_function_length": item(not long_funcs, 3, 3, long_funcs, f"longest function {longest} lines <= {MAX_FUNCTION_LINES}"),
        "C2_module_length": item(not long_modules, 2, 2, long_modules, f"longest module {longest_module} lines <= {MAX_MODULE_LINES}"),
        "C3_nesting": item(not deep, 2, 2, deep, f"max nesting depth {max_depth} <= {MAX_NESTING}"),
        "C4_exception_hygiene": item(not c4_bad, 3, 3, c4_bad, "no bare or swallow-only broad except handlers"),
        "C5_public_api_docs_types": item(not c5_bad, 3, 3, c5_bad, "public API has docstrings and full annotations"),
        "C6_no_global_mutable_state": item(not c6_bad, 2, 2, c6_bad, "no global statements; mutable module state is UPPER_CASE"),
    }
    points = sum(int(entry["points"]) for entry in items.values())
    return {"points": points, "max": 15, "ok": points == 15, "items": items, "errors": []}
