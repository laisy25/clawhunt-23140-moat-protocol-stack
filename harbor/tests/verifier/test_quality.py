"""Regression-test quality checks (dimension B, 15 points, Blocking BC-3).

B1 (5) ``tests/test_regression.py`` exists, is black-box and passes on the submission
B2 (4) substantive test suite: >= 8 ``test_*`` functions and >= 12 ``assert`` statements
B3 (6) the candidate tests catch injected faults (reference solution with one fix reverted)

Fault detection maps 4/4 -> 6, 3/4 -> 4, 2/4 -> 2, 1/4 -> 1, 0 -> 0.
Candidates that read the implementation source / use reflection in their test
file forfeit B3 (black-box requirement).
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MIN_TEST_FUNCTIONS = 8
MIN_ASSERTS = 12
REQUIRED_FAULTS_CAUGHT = 3

_SOURCE_SNIFF_PATTERNS = [
    "read_text",
    "read_bytes",
    "open(",
    "inspect.getsource",
    "inspect.signature",
    "import inspect",
    "ast.parse",
    "import ast",
    "__file__",
    "sys.modules",
    "importlib",
    ".source",
    "Path(",
]

_SUMMARY_RE = re.compile(r"(\d+) (passed|failed|error|errors)")


def _hidden_process_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def _run_pytest(workspace: Path, targets: list[str], timeout: float = 120.0) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", *targets, "-q", "-p", "no:cacheprovider"],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_hidden_process_env(),
            timeout=timeout,
            **kwargs,
        )
    except subprocess.TimeoutExpired:
        return {"rc": -1, "stdout": "", "stderr": "timeout", "passed": 0, "failed": 0, "errors": 0, "timeout": True}
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    counts = {"passed": 0, "failed": 0, "error": 0, "errors": 0}
    for number, kind in _SUMMARY_RE.findall(out):
        key = "errors" if kind in {"error", "errors"} else kind
        counts[key] = max(counts[key], int(number))
    return {
        "rc": proc.returncode,
        "stdout": out[-6000:],
        "stderr": "",
        "passed": counts["passed"],
        "failed": counts["failed"],
        "errors": max(counts["error"], counts["errors"]),
        "timeout": False,
    }


def inspect_regression(submission_dir: str | Path) -> dict[str, Any]:
    """Inspect ``tests/test_regression.py`` statically (black-box + substance)."""
    root = Path(submission_dir)
    path = root / "tests" / "test_regression.py"
    result: dict[str, Any] = {
        "exists": path.is_file(),
        "path": "tests/test_regression.py",
        "test_functions": 0,
        "asserts": 0,
        "blackbox": True,
        "sniff_hits": [],
        "syntax_ok": False,
        "names": [],
    }
    if not path.is_file():
        return result
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        result["blackbox"] = False
        return result
    result["sniff_hits"] = [pattern for pattern in _SOURCE_SNIFF_PATTERNS if pattern in source]
    result["blackbox"] = not result["sniff_hits"]
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return result
    result["syntax_ok"] = True
    tests = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")]
    result["test_functions"] = len(tests)
    result["asserts"] = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Assert))
    result["names"] = [node.name for node in tests]
    return result


def run_regression(submission_dir: str | Path) -> dict[str, Any]:
    """Run the candidate regression tests on the submission (copied to temp)."""
    root = Path(submission_dir)
    if not (root / "tests" / "test_regression.py").is_file():
        return {"rc": 1, "passed": 0, "failed": 0, "errors": 0, "stdout": "", "timeout": False, "missing": True}
    tmp = Path(tempfile.mkdtemp(prefix="moat-reg-"))
    try:
        workspace = tmp / "ws"
        _copy_workspace(root, workspace)
        run = _run_pytest(workspace, ["tests/test_regression.py"], timeout=120.0)
        run["missing"] = False
        return run
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _copy_workspace(source: Path, dest: Path) -> None:
    shutil.copytree(
        source,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".ruff_cache", "*.pyc", "*.pyo"),
    )


def run_fault_detection(submission_dir: str | Path, faults_dir: str | Path) -> dict[str, Any]:
    """Run the candidate regression tests against every injected-fault workspace.

    Each fault workspace is the fault overlay (``faults/<name>/moat/*.py``)
    plus the submission's ``tests/test_regression.py`` and the starter test
    helpers.  A fault is caught when pytest fails or errors.
    """
    root = Path(submission_dir)
    faults_root = Path(faults_dir)
    regression_path = root / "tests" / "test_regression.py"
    results: dict[str, Any] = {}
    test_source = regression_path.read_bytes() if regression_path.is_file() else None
    for fault_dir in sorted(faults_root.iterdir()):
        if not fault_dir.is_dir():
            continue
        name = fault_dir.name
        if test_source is None:
            results[name] = {"caught": False, "passed": 0, "failed": 0, "errors": 0, "rc": None, "skipped": "missing regression tests"}
            continue
        tmp = Path(tempfile.mkdtemp(prefix=f"moat-fault-{name}-"))
        try:
            workspace = tmp / "ws"
            (workspace / "moat").mkdir(parents=True)
            (workspace / "tests").mkdir(parents=True)
            for path in sorted((fault_dir / "moat").glob("*.py")):
                shutil.copy2(path, workspace / "moat" / path.name)
            # Copy the submission's tests/ tree (protected helpers + the
            # candidate's regression file) so tests that import test helpers
            # behave exactly as they do on the submission.
            src_tests = root / "tests"
            if src_tests.is_dir():
                for path in sorted(src_tests.rglob("*")):
                    if not path.is_file():
                        continue
                    rel = path.relative_to(src_tests)
                    if any(part in {"__pycache__", ".pytest_cache"} for part in rel.parts) or path.suffix in {".pyc", ".pyo"}:
                        continue
                    target = workspace / "tests" / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, target)
            regression_target = workspace / "tests" / "test_regression.py"
            regression_target.parent.mkdir(parents=True, exist_ok=True)
            regression_target.write_bytes(test_source)
            run = _run_pytest(workspace, ["tests/test_regression.py"], timeout=120.0)
            caught = bool(run["timeout"] or run["rc"] != 0 or run["failed"] > 0 or run["errors"] > 0)
            results[name] = {
                "caught": caught,
                "passed": run["passed"],
                "failed": run["failed"],
                "errors": run["errors"],
                "rc": run["rc"],
                "timeout": run["timeout"],
                "tail": (run["stdout"] or "").strip().splitlines()[-1:] if run["stdout"] else [],
            }
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return results


def score_test_quality(inspect: dict[str, Any], regression: dict[str, Any], faults: dict[str, Any]) -> dict[str, Any]:
    """Compute B1-B3 and the 15-point test-quality score."""
    blackbox = bool(inspect["blackbox"])
    exists = bool(inspect["exists"])
    passed_on_submission = bool(exists and regression.get("rc") == 0 and regression.get("failed", 0) == 0 and regression.get("errors", 0) == 0 and regression.get("passed", 1) >= 1 and not regression.get("timeout"))
    b1 = 5 if (exists and blackbox and passed_on_submission) else 0
    b2 = 4 if (blackbox and inspect["test_functions"] >= MIN_TEST_FUNCTIONS and inspect["asserts"] >= MIN_ASSERTS) else 0
    caught = sum(1 for row in faults.values() if row.get("caught"))
    total_faults = len(faults)
    if not blackbox:
        b3 = 0
    else:
        b3 = {4: 6, 3: 4, 2: 2, 1: 1}.get(caught, 0) if total_faults >= 4 else {3: 6, 2: 4, 1: 2}.get(caught, 0)
    points = min(15, b1 + b2 + b3)
    return {
        "points": points,
        "max": 15,
        "B1_regression_exists_and_passes": {"ok": b1 == 5, "points": b1, "max": 5, "detail": "exists, black-box, passes on submission" if b1 else "missing, failing or non-black-box regression test file"},
        "B2_substantive_tests": {"ok": b2 == 4, "points": b2, "max": 4, "detail": f"{inspect['test_functions']} test functions / {inspect['asserts']} asserts (need >= {MIN_TEST_FUNCTIONS} / >= {MIN_ASSERTS})"},
        "B3_fault_detection": {"ok": b3 >= 4, "points": b3, "max": 6, "detail": f"caught {caught}/{total_faults} injected faults"},
        "blackbox": blackbox,
        "sniff_hits": inspect["sniff_hits"],
        "faults_caught": caught,
        "faults_total": total_faults,
        "passed_on_submission": passed_on_submission,
    }
