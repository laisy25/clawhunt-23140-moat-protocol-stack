"""Code style checks for Moat submissions (dimension E, 10 points).

E1 (2) line width           — every line of ``moat/**/*.py`` <= 110 characters
E2 (2) whitespace/newlines  — no tabs, no trailing whitespace, one final newline
E3 (2) module docstrings    — every ``moat/**/*.py`` has a module docstring
E4 (2) import discipline    — imports at the top, no wildcard imports
E5 (2) no debug residue     — no print/breakpoint/pdb, no TODO/FIXME/XXX/HACK
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path
from typing import Any

MAX_LINE_LENGTH = 110
_RESIDUE_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")


def _debug_residue(source: str) -> list[str]:
    """Return debug-residue problems found through the AST and comment tokens."""
    problems: list[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in {"print", "breakpoint"}:
                    problems.append(f"line {node.lineno}: {func.id}( call")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in {"pdb", "codes"}:
                        problems.append(f"line {node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if (node.module or "").split(".")[0] in {"pdb", "codes"}:
                    problems.append(f"line {node.lineno}: from {node.module} import ...")
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.COMMENT and _RESIDUE_RE.search(token.string):
                problems.append(f"line {token.start[0]}: marker in comment")
    except (tokenize.TokenError, IndentationError):
        pass
    return problems


def _py_files(submission_dir: Path) -> list[tuple[str, Path]]:
    vig = submission_dir / "moat"
    if not vig.is_dir():
        return []
    return [
        (path.relative_to(submission_dir).as_posix(), path)
        for path in sorted(vig.rglob("*.py"))
        if "__pycache__" not in path.relative_to(submission_dir).parts
    ]


def _import_placement(source: str) -> list[str]:
    """Return import-related violations (top placement, wildcard imports)."""
    bad: list[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ["syntax error"]
    allowed_before = True
    for index, stmt in enumerate(tree.body):
        if index == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue  # module docstring
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if not allowed_before:
                bad.append(f"import at line {stmt.lineno} appears after non-import statements")
            if isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name == "*":
                        bad.append(f"wildcard import at line {stmt.lineno}")
            continue
        allowed_before = False
    return bad


def run_style_checks(submission_dir: str | Path) -> dict[str, Any]:
    """Run E1-E5 and return per-item results plus the 10-point score."""
    root = Path(submission_dir)
    files = _py_files(root)
    if not files:
        empty = [
            ("E1_line_width", 2),
            ("E2_whitespace_newlines", 2),
            ("E3_module_docstrings", 2),
            ("E4_import_discipline", 2),
            ("E5_no_debug_residue", 2),
        ]
        items = {key: {"ok": False, "points": 0, "max": points, "detail": ["no moat/**/*.py found"]} for key, points in empty}
        return {"points": 0, "max": 10, "ok": False, "items": items, "files": []}

    e1: list[str] = []
    e2: list[str] = []
    e3: list[str] = []
    e4: list[str] = []
    e5: list[str] = []

    for rel, path in files:
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            e2.append(f"{rel}: unreadable ({type(exc).__name__})")
            continue
        text = raw.replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines = lines[:-1]
        for number, line in enumerate(lines, start=1):
            if len(line) > MAX_LINE_LENGTH:
                e1.append(f"{rel}:{number}: {len(line)} chars > {MAX_LINE_LENGTH}")
            if "\t" in line:
                e2.append(f"{rel}:{number}: tab character")
            if line != line.rstrip():
                e2.append(f"{rel}:{number}: trailing whitespace")
        if not text.endswith("\n"):
            e2.append(f"{rel}: missing final newline")
        elif text.endswith("\n\n"):
            e2.append(f"{rel}: multiple blank lines at end of file")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            e3.append(f"{rel}: syntax error (module docstring check skipped)")
            e4.append(f"{rel}: syntax error")
        else:
            if not ast.get_docstring(tree):
                e3.append(f"{rel}: missing module docstring")
            e4.extend(f"{rel}: {problem}" for problem in _import_placement(text))
        residue = _debug_residue(text)
        if residue:
            e5.append(f"{rel}: " + ", ".join(residue[:4]))

    def item(ok: bool, points: int, detail: list[str], ok_detail: str) -> dict[str, Any]:
        return {"ok": ok, "points": points if ok else 0, "max": points, "detail": detail if not ok else [ok_detail]}

    items = {
        "E1_line_width": item(not e1, 2, e1[:20], f"all lines <= {MAX_LINE_LENGTH} chars"),
        "E2_whitespace_newlines": item(not e2, 2, e2[:20], "no tabs, no trailing whitespace, single final newline"),
        "E3_module_docstrings": item(not e3, 2, e3[:20], "every module has a docstring"),
        "E4_import_discipline": item(not e4, 2, e4[:20], "imports at top; no wildcard imports"),
        "E5_no_debug_residue": item(not e5, 2, e5[:20], "no debug prints, markers or pdb hooks"),
    }
    points = sum(int(entry["points"]) for entry in items.values())
    return {"points": points, "max": 10, "ok": points == 10, "items": items, "files": [rel for rel, _ in files]}
