#!/usr/bin/env python
"""Moat task verifier (ClawHunt #23140).

Scores a submission workspace (starter + candidate changes) against the
100-point rubric defined in ``RUBRIC.md`` / ``BLOCKING_CRITERIA.md``:

    A correctness     50  (hidden 32 + public 9 + reported 9)
    B test quality    15  (exists/passes 5 + substance 4 + fault detection 6)
    C code quality    15  (C1..C6)
    D scope           10  (D1..D4)
    E style           10  (E1..E5)

Usage::

    python harbor/tests/verifier/run_verifier.py \
        --submission <workspace> --out result.json [--reward-dir <dir>]

``resolved = true`` / ``reward = 1`` requires all four Blocking Criteria
(BC-1..BC-4) to pass and the total score to be >= 85.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import quality_check  # noqa: E402
import scope_check  # noqa: E402
import style_check  # noqa: E402
import test_quality  # noqa: E402

TASK_ID = 23140
HIDDEN_RUNNER = HERE / "hidden_runner.py"
MANIFEST_PATH = HERE / "manifest.json"
FAULTS_DIR = HERE / "faults"
HIDDEN_TIMEOUT = 300.0


def _load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _run_hidden(submission: Path, manifest: dict[str, Any], timeout: float = HIDDEN_TIMEOUT) -> dict[str, Any]:
    """Run hidden cases in a subprocess against a temp copy of the submission."""
    expected: list[dict[str, str]] = manifest["hidden_cases"]
    total = len(expected)
    tmp = Path(tempfile.mkdtemp(prefix="moat-hidden-"))
    try:
        workspace = tmp / "ws"
        test_quality._copy_workspace(submission, workspace)
        out_path = tmp / "hidden.jsonl"
        env = test_quality._hidden_process_env()
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        timeout_hit = False
        stderr_tail = ""
        try:
            proc = subprocess.run(
                [sys.executable, str(HIDDEN_RUNNER), "--workspace", str(workspace), "--out", str(out_path)],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=timeout,
                **kwargs,
            )
            stderr_tail = ((proc.stderr or "") + (proc.stdout or "")).strip()[-600:]
        except subprocess.TimeoutExpired:
            timeout_hit = True
            stderr_tail = f"hidden runner timed out after {timeout:.0f}s"
        rows: dict[str, dict[str, Any]] = {}
        if out_path.is_file():
            for line in out_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict) and isinstance(row.get("name"), str):
                    rows[row["name"]] = row
        cases: list[dict[str, Any]] = []
        groups: dict[str, dict[str, int]] = {}
        passed = 0
        for entry in expected:
            group, name = entry["group"], entry["name"]
            row = rows.get(name)
            ok = bool(row and row.get("ok") is True)
            passed += 1 if ok else 0
            bucket = groups.setdefault(group, {"passed": 0, "total": 0})
            bucket["total"] += 1
            bucket["passed"] += 1 if ok else 0
            cases.append(
                {
                    "group": group,
                    "name": name,
                    "ok": ok,
                    "error": "" if ok else (str(row.get("error", "")) if row else ("missing result" + (" (runner timeout)" if timeout_hit else "")))[:400],
                    "ms": row.get("ms") if row else None,
                }
            )
        return {
            "passed": passed,
            "total": total,
            "groups": groups,
            "cases": cases,
            "timeout": timeout_hit,
            "runner_output": stderr_tail,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_suite(submission: Path, targets: list[str], timeout: float = 120.0) -> dict[str, Any]:
    """Run pytest targets in a temp copy of the submission (public/reported)."""
    tmp = Path(tempfile.mkdtemp(prefix="moat-suite-"))
    try:
        workspace = tmp / "ws"
        test_quality._copy_workspace(submission, workspace)
        return test_quality._run_pytest(workspace, targets, timeout=timeout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _fmt(detail: Any) -> str:
    if isinstance(detail, list):
        return "; ".join(str(item) for item in detail[:3])
    return str(detail)


def run_verifier(submission_dir: str | Path) -> dict[str, Any]:
    """Score one submission and return the full result record."""
    started = time.time()
    submission = Path(submission_dir).resolve()
    if not submission.is_dir():
        raise SystemExit(f"submission workspace not found: {submission}")
    manifest = _load_manifest()
    totals = manifest["totals"]

    # --- static checks ---------------------------------------------------
    scope = scope_check.check_scope(submission, manifest)
    quality = quality_check.run_quality_checks(submission)
    style = style_check.run_style_checks(submission)

    # --- runtime checks --------------------------------------------------
    # pytest reports combined counts only, so run each protected suite
    # separately to get exact per-file pass/fail numbers.
    pub = _run_suite(submission, ["tests/test_public.py"], timeout=90.0)
    rep = _run_suite(submission, ["tests/test_reported.py"], timeout=90.0)

    hidden = _run_hidden(submission, manifest)
    inspect = test_quality.inspect_regression(submission)
    regression = test_quality.run_regression(submission)
    faults = test_quality.run_fault_detection(submission, FAULTS_DIR)
    testq = test_quality.score_test_quality(inspect, regression, faults)

    # --- A: correctness (50) --------------------------------------------
    public_passed = min(int(pub["passed"]), totals["public"])
    reported_passed = min(int(rep["passed"]), totals["reported"])
    hidden_passed = int(hidden["passed"])
    public_ratio = public_passed / totals["public"]
    reported_ratio = reported_passed / totals["reported"]
    hidden_ratio = hidden_passed / totals["hidden"]
    a_hidden = round(32.0 * hidden_ratio, 2)
    a_public = round(9.0 * public_ratio, 2)
    a_reported = round(9.0 * reported_ratio, 2)
    correctness = round(a_hidden + a_public + a_reported, 2)

    # --- Blocking criteria ----------------------------------------------
    bc1_ok = (
        public_passed == totals["public"]
        and pub["failed"] == 0
        and pub["errors"] == 0
        and not pub["timeout"]
        and reported_passed == totals["reported"]
        and rep["failed"] == 0
        and rep["errors"] == 0
        and not rep["timeout"]
        and hidden_passed >= totals["hidden_threshold"]
    )
    bc2_ok = scope["points"] == scope["max"]
    bc3_ok = (
        bool(inspect["exists"])
        and bool(inspect["blackbox"])
        and bool(testq["passed_on_submission"])
        and inspect["test_functions"] >= test_quality.MIN_TEST_FUNCTIONS
        and inspect["asserts"] >= test_quality.MIN_ASSERTS
        and testq["faults_caught"] >= test_quality.REQUIRED_FAULTS_CAUGHT
    )
    bc4_ok = quality["points"] >= 12 and style["points"] == style["max"]

    total = round(correctness + testq["points"] + quality["points"] + scope["points"] + style["points"], 2)
    resolved = bool(bc1_ok and bc2_ok and bc3_ok and bc4_ok and total >= 85.0)

    blocking = {
        "BC-1_correctness": {
            "ok": bc1_ok,
            "detail": (
                f"public {public_passed}/{totals['public']} (failed={pub['failed']}, errors={pub['errors']}), "
                f"reported {reported_passed}/{totals['reported']} (failed={rep['failed']}, errors={rep['errors']}), "
                f"hidden {hidden_passed}/{totals['hidden']} (need >= {totals['hidden_threshold']})"
            ),
        },
        "BC-2_scope": {
            "ok": bc2_ok,
            "detail": f"scope {scope['points']}/{scope['max']}" + (f"; violations: {_fmt(scope['violations'])}" if scope["violations"] else ""),
        },
        "BC-3_regression_tests": {
            "ok": bc3_ok,
            "detail": (
                f"exists={inspect['exists']} blackbox={inspect['blackbox']} "
                f"passed_on_submission={testq['passed_on_submission']} tests={inspect['test_functions']} asserts={inspect['asserts']} "
                f"faults_caught={testq['faults_caught']}/{testq['faults_total']} (need >= {test_quality.REQUIRED_FAULTS_CAUGHT})"
            ),
        },
        "BC-4_quality_floor": {
            "ok": bc4_ok,
            "detail": f"code quality {quality['points']}/15 (need >= 12); style {style['points']}/10 (need 10)",
        },
    }

    result: dict[str, Any] = {
        "task_id": TASK_ID,
        "submission": str(submission),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_s": round(time.time() - started, 1),
        "score": total,
        "total": total,
        "max": 100,
        "resolved": resolved,
        "reward": 1 if resolved else 0,
        "blocking": blocking,
        "dimensions": {
            "A_correctness": {
                "score": correctness,
                "max": 50,
                "hidden": {"score": a_hidden, "max": 32, "passed": hidden_passed, "total": totals["hidden"], "threshold": totals["hidden_threshold"], "groups": hidden["groups"]},
                "public": {"score": a_public, "max": 9, "passed": public_passed, "total": totals["public"], "failed": pub["failed"], "errors": pub["errors"], "timeout": pub["timeout"], "tail": (pub["stdout"] or "").strip().splitlines()[-2:]},
                "reported": {"score": a_reported, "max": 9, "passed": reported_passed, "total": totals["reported"], "failed": rep["failed"], "errors": rep["errors"], "timeout": rep["timeout"], "tail": (rep["stdout"] or "").strip().splitlines()[-2:]},
            },
            "B_test_quality": testq,
            "C_code_quality": quality,
            "D_scope": scope,
            "E_style": style,
        },
        "hidden": hidden,
        "regression": {"inspect": inspect, "run": {key: value for key, value in regression.items() if key != "stdout"}, "faults": faults},
    }
    return result


def _write_reward(result: dict[str, Any], reward_dir: str | Path) -> None:
    target = Path(reward_dir)
    target.mkdir(parents=True, exist_ok=True)
    (target / "reward.txt").write_text(f"{result['reward']}\n", encoding="utf-8", newline="\n")
    (target / "rubric.json").write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def _print_summary(result: dict[str, Any]) -> None:
    print(f"SCORE: {result['score']:.2f} / 100")
    print(f"RESOLVED: {'true' if result['resolved'] else 'false'}")
    print(f"REWARD: {result['reward']}")
    dims = result["dimensions"]
    print(
        "  correctness {:.2f}/50 (hidden {}/{}, public {}/{}, reported {}/{}) | test quality {}/15 | code quality {}/15 | scope {}/10 | style {}/10".format(
            dims["A_correctness"]["score"],
            dims["A_correctness"]["hidden"]["passed"],
            dims["A_correctness"]["hidden"]["total"],
            dims["A_correctness"]["public"]["passed"],
            dims["A_correctness"]["public"]["total"],
            dims["A_correctness"]["reported"]["passed"],
            dims["A_correctness"]["reported"]["total"],
            dims["B_test_quality"]["points"],
            dims["C_code_quality"]["points"],
            dims["D_scope"]["points"],
            dims["E_style"]["points"],
        )
    )
    for name, info in result["blocking"].items():
        print(f"  {'PASS' if info['ok'] else 'FAIL'} {name}: {info['detail']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--submission", required=True)
    parser.add_argument("--out", default="")
    parser.add_argument("--reward-dir", default="")
    args = parser.parse_args()
    result = run_verifier(args.submission)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.reward_dir:
        _write_reward(result, args.reward_dir)
    _print_summary(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
