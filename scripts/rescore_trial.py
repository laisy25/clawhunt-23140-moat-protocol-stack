#!/usr/bin/env python
"""Re-score the recorded strong-model submission without the trial sandbox.

Overlays ``evidence/model_trial/submission/files/`` onto a fresh copy of the
starter workspace and runs the delivered verifier.  Prints the score and
checks that it matches the recorded ``evidence/model_trial/verifier_result.json``.

Usage (from the repository root)::

    python scripts/rescore_trial.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
STARTER = ROOT / "harbor" / "environment" / "workspace"
SUBMISSION = ROOT / "evidence" / "model_trial" / "submission" / "files"
RECORDED = ROOT / "evidence" / "model_trial" / "verifier_result.json"
VERIFIER = ROOT / "harbor" / "tests" / "verifier" / "run_verifier.py"


def _kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": 0x08000000}
    return {}


def main() -> int:
    if not SUBMISSION.is_dir():
        raise SystemExit(f"missing recorded submission: {SUBMISSION}")
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    tmp = Path(tempfile.mkdtemp(prefix="moat-rescore-"))
    try:
        workspace = tmp / "ws"
        shutil.copytree(
            STARTER,
            workspace,
            ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".ruff_cache", "*.pyc", "*.pyo"),
        )
        for path in sorted(SUBMISSION.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(SUBMISSION)
            target = workspace / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
        out = tmp / "result.json"
        proc = subprocess.run(
            [sys.executable, str(VERIFIER), "--submission", str(workspace), "--out", str(out)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=600,
            **_kwargs(),
        )
        print((proc.stdout or "").strip())
        if proc.stderr and proc.stderr.strip():
            print(proc.stderr.strip()[-800:], file=sys.stderr)
        if proc.returncode != 0 or not out.is_file():
            raise SystemExit("rescore failed")
        result = json.loads(out.read_text(encoding="utf-8"))
        recorded = json.loads(RECORDED.read_text(encoding="utf-8"))
        same = (
            abs(result["score"] - recorded["score"]) < 0.001
            and result["resolved"] == recorded["resolved"]
            and result["reward"] == recorded["reward"]
        )
        print(f"rescore score={result['score']:.2f} resolved={result['resolved']} reward={result['reward']} | matches recorded: {same}")
        if not same:
            raise SystemExit("rescore differs from the recorded result")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
