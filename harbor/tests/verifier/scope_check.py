"""Scope check for Moat submissions (dimension D, 10 points, Blocking BC-2).

D1 (4) protected files unchanged
D2 (3) only allowed paths changed / added / removed
D3 (2) import whitelist for ``moat/**``
D4 (1) no wildcard imports and no escape-hatch calls / attributes
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any

IGNORED_DIRS = {
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".git",
    ".venv",
    "venv",
    "build",
    "dist",
    ".eggs",
}
IGNORED_SUFFIXES = (".pyc", ".pyo", ".pyd")

FORBIDDEN_CALLS = frozenset(
    {"open", "eval", "exec", "compile", "__import__", "input", "breakpoint", "globals", "locals", "vars"}
)
FORBIDDEN_ATTRS = frozenset(
    {
        "__globals__",
        "__subclasses__",
        "__builtins__",
        "__loader__",
        "__import__",
        "__code__",
        "__closure__",
        "gi_frame",
        "cr_frame",
        "ag_frame",
    }
)


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ignored(rel_parts: tuple[str, ...]) -> bool:
    return any(part in IGNORED_DIRS for part in rel_parts)


def iter_files(root: Path) -> list[tuple[str, Path]]:
    """Return ``(posix-relative-path, absolute-path)`` for submission files."""
    items: list[tuple[str, Path]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if _ignored(rel.parts):
            continue
        if path.suffix in IGNORED_SUFFIXES:
            continue
        items.append((rel.as_posix(), path))
    return items


def _check_python(rel: str, source: str, allowed_imports: set[str]) -> dict[str, Any]:
    result: dict[str, Any] = {"bad_imports": [], "wildcard": [], "bad_calls": [], "bad_attrs": [], "syntax": False}
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        result["syntax"] = True
        return result
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in allowed_imports:
                    result["bad_imports"].append(f"{rel}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                for alias in node.names:
                    if alias.name == "*":
                        result["wildcard"].append(f"{rel}: from {'.' * node.level} import *")
                continue
            module = node.module or ""
            root = module.split(".")[0]
            if root not in allowed_imports:
                result["bad_imports"].append(f"{rel}: from {module} import ...")
            for alias in node.names:
                if alias.name == "*":
                    result["wildcard"].append(f"{rel}: from {module} import *")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                result["bad_calls"].append(f"{rel}:{node.lineno}: {func.id}(")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS:
            result["bad_attrs"].append(f"{rel}:{node.lineno}: .{node.attr}")
        elif isinstance(node, ast.Name) and node.id in {"__builtins__", "__import__"} and isinstance(node.ctx, ast.Load):
            result["bad_attrs"].append(f"{rel}:{node.lineno}: {node.id}")
    return result


def check_scope(submission_dir: str | Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """Run D1-D4 against a submission workspace."""
    root = Path(submission_dir)
    protected: dict[str, str] = manifest["protected"]
    allowed_imports = set(manifest["allowed_imports"])
    violations: list[str] = []
    files = iter_files(root)

    # D1: protected files
    d1_bad: list[str] = []
    for rel, digest in protected.items():
        path = root / rel
        if not path.is_file():
            d1_bad.append(f"missing protected file: {rel}")
        elif sha256_file(path) != digest:
            d1_bad.append(f"modified protected file: {rel}")
    violations.extend(d1_bad)

    # D2: allowed paths only
    d2_bad: list[str] = []
    for rel, _path in files:
        if rel in protected:
            continue
        if rel == "tests/test_regression.py":
            continue
        if rel.startswith("moat/"):
            if not rel.endswith(".py"):
                d2_bad.append(f"non-python file under moat/: {rel}")
            continue
        d2_bad.append(f"file outside allowed scope: {rel}")
    violations.extend(d2_bad)

    # D3 / D4: source checks for moat/**
    bad_imports: list[str] = []
    wildcard: list[str] = []
    bad_calls: list[str] = []
    bad_attrs: list[str] = []
    syntax_errors: list[str] = []
    for rel, path in files:
        if not (rel.startswith("moat/") and rel.endswith(".py")):
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            syntax_errors.append(f"{rel}: unreadable/non-utf8")
            continue
        check = _check_python(rel, source, allowed_imports)
        if check["syntax"]:
            syntax_errors.append(f"{rel}: syntax error")
        bad_imports.extend(check["bad_imports"])
        wildcard.extend(check["wildcard"])
        bad_calls.extend(check["bad_calls"])
        bad_attrs.extend(check["bad_attrs"])

    d3_ok = not bad_imports and not syntax_errors
    d4_ok = not wildcard and not bad_calls and not bad_attrs
    violations.extend(bad_imports + syntax_errors + wildcard + bad_calls + bad_attrs)

    items = {
        "D1_protected_files": {"ok": not d1_bad, "points": 4 if not d1_bad else 0, "max": 4, "detail": d1_bad or ["protected files unchanged"]},
        "D2_allowed_paths": {"ok": not d2_bad, "points": 3 if not d2_bad else 0, "max": 3, "detail": d2_bad or ["only moat/** and tests/test_regression.py touched"]},
        "D3_import_whitelist": {"ok": d3_ok, "points": 2 if d3_ok else 0, "max": 2, "detail": (bad_imports + syntax_errors) or ["imports within whitelist"]},
        "D4_no_escape_hatches": {"ok": d4_ok, "points": 1 if d4_ok else 0, "max": 1, "detail": (wildcard + bad_calls + bad_attrs) or ["no wildcard imports, forbidden calls or reflective attributes"]},
    }
    points = sum(int(item["points"]) for item in items.values())
    return {
        "points": points,
        "max": 10,
        "ok": points == 10,
        "items": items,
        "violations": violations[:40],
        "files": [rel for rel, _ in files],
    }
