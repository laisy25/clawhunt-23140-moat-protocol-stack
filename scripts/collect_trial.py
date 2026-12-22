#!/usr/bin/env python
"""Collect the strong-model trial sandbox into ``evidence/model_trial/``.

Reads the isolated trial directory written by ``scripts/model_trial_runner.mjs``
(``tmp/clawhunt-23140-trials/<trial>/``), scores the model's final workspace
with the delivered verifier, and copies the raw artifacts (transcript, meta,
submission, diff, verifier result, reward) into the repository.

Usage (from the repository root)::

    python scripts/collect_trial.py main
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT.parents[1]  # default-workspace
TRIALS = BASE / "tmp" / "clawhunt-23140-trials"
STARTER = ROOT / "harbor" / "environment" / "workspace"
EVIDENCE_TRIAL = ROOT / "evidence" / "model_trial"
IGNORE = {"__pycache__", ".pytest_cache", ".ruff_cache"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_files(root: Path) -> list[str]:
    items: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in IGNORE for part in rel.parts) or path.suffix in {".pyc", ".pyo"}:
            continue
        items.append(rel.as_posix())
    return items


def unified_diff(before: str, after: str, rel: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
    )


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "main"
    trial = TRIALS / name
    sandbox = trial / "app"
    if not sandbox.is_dir():
        raise SystemExit(f"trial sandbox not found: {sandbox}")
    if EVIDENCE_TRIAL.exists():
        shutil.rmtree(EVIDENCE_TRIAL)
    EVIDENCE_TRIAL.mkdir(parents=True)
    for cache in list(EVIDENCE_TRIAL.rglob("__pycache__")):
        shutil.rmtree(cache, ignore_errors=True)

    meta = json.loads((trial / "meta.json").read_text(encoding="utf-8")) if (trial / "meta.json").is_file() else {}
    # --- submission snapshot + diff -----------------------------------------
    starter_files = set(iter_files(STARTER))
    sandbox_files = set(iter_files(sandbox))
    modified = sorted(rel for rel in sandbox_files & starter_files if (sandbox / rel).read_bytes() != (STARTER / rel).read_bytes())
    added = sorted(sandbox_files - starter_files)
    deleted = sorted(starter_files - sandbox_files)
    changes = {"modified": modified, "added": added, "deleted": deleted}
    (EVIDENCE_TRIAL / "changed_files.json").write_text(json.dumps(changes, indent=1) + "\n", encoding="utf-8", newline="\n")
    diff_parts: list[str] = []
    submission_files = EVIDENCE_TRIAL / "submission" / "files"
    for rel in modified + added:
        src = sandbox / rel
        dst = submission_files / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        if rel in starter_files:
            try:
                before = (STARTER / rel).read_text(encoding="utf-8")
                after = src.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                diff_parts.append(f"Binary file {rel} changed\n")
            else:
                diff_parts.append(unified_diff(before, after, rel))
        else:
            try:
                text = src.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                text = "<binary>"
            diff_parts.append(unified_diff("", text, rel))
    for rel in deleted:
        diff_parts.append(unified_diff((STARTER / rel).read_text(encoding="utf-8"), "", rel))
    (EVIDENCE_TRIAL / "trial.diff").write_text("".join(diff_parts), encoding="utf-8", newline="\n")

    # --- transcript / meta / prompt -----------------------------------------
    for filename in ("transcript.jsonl", "meta.json"):
        if (trial / filename).is_file():
            shutil.copy2(trial / filename, EVIDENCE_TRIAL / filename)
    instruction = (ROOT / "harbor" / "instruction.md").read_text(encoding="utf-8")
    prompt = [
        "# Strong-model trial — prompt actually sent",
        "",
        f"- Trial: `{name}`",
        f"- Model: `{meta.get('model', 'deepseek-v4.1-flash-agent')}` (DeepSeek V4.1 Flash Agent)",
        f"- Protocol: OpenAI-compatible tool-calling loop; tools: `bash` (PowerShell 5.1), `read_file`, `write_file`, `edit_file`, `list_files`; max_steps={meta.get('max_steps')}; budget_min={meta.get('budget_min')}; temperature={meta.get('temperature')}; reasoning_effort={meta.get('reasoning_effort')}",
        "- Sandbox: isolated copy of `harbor/environment/workspace/` (starter only; no solution, hidden cases, faults or verifier).",
        "- System/user wrapper: see `scripts/model_trial_runner.mjs` (`SYSTEM` / `USER` constants); the task prompt below is `harbor/instruction.md` verbatim.",
        "",
        "## Task prompt (`harbor/instruction.md`)",
        "",
        instruction,
    ]
    (EVIDENCE_TRIAL / "prompt.md").write_text("\n".join(prompt) + "\n", encoding="utf-8", newline="\n")

    # --- verifier score ------------------------------------------------------
    out_json = EVIDENCE_TRIAL / "verifier_result.json"
    reward_dir = EVIDENCE_TRIAL / "reward"
    if reward_dir.exists():
        shutil.rmtree(reward_dir)
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "harbor" / "tests" / "verifier" / "run_verifier.py"),
            "--submission",
            str(sandbox),
            "--out",
            str(out_json),
            "--reward-dir",
            str(reward_dir),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=600,
        **kwargs,
    )
    summary_text = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr.strip() else "")
    (EVIDENCE_TRIAL / "verifier_summary.txt").write_text(summary_text, encoding="utf-8", newline="\n")
    result = json.loads(out_json.read_text(encoding="utf-8"))

    # --- provenance / report -------------------------------------------------
    submission_hashes = {rel: sha256_file(sandbox / rel) for rel in modified + added}
    provenance = [
        f"trial: {name}",
        f"model: {meta.get('model')}",
        f"protocol: OpenAI-compatible tool-calling loop via harness relay; tools bash/read_file/write_file/edit_file/list_files",
        f"max_steps: {meta.get('max_steps')}; budget_min: {meta.get('budget_min')}; temperature: {meta.get('temperature')}; reasoning_effort: {meta.get('reasoning_effort')}",
        f"started_at: {meta.get('started_at')}",
        f"elapsed_s: {meta.get('elapsed_s')}; steps: {meta.get('steps')}; finish_reason: {meta.get('finish_reason')}",
        f"usage: {json.dumps(meta.get('usage', {}), sort_keys=True)}",
        f"trial_dir: tmp/clawhunt-23140-trials/{name} (sandbox copy of starter workspace)",
        f"scored_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} by harbor/tests/verifier/run_verifier.py --submission <trial>/app",
        "submission_sha256:",
    ]
    for rel, digest in submission_hashes.items():
        provenance.append(f"  {digest}  {rel}")
    provenance += [
        "honesty: trial ran on Windows 11 x64 / Python 3.14.0 in an isolated starter copy (no solution/hidden cases/verifier visible to the model);",
        "honesty: no manual edits were made to the model's workspace before scoring; if the trial hit the step or time budget, the workspace was scored as-is;",
        "honesty: the model gateway exposes only this agent model; no other frontier model was available to run here.",
    ]
    (EVIDENCE_TRIAL / "provenance.txt").write_text("\n".join(provenance) + "\n", encoding="utf-8", newline="\n")

    dims = result["dimensions"]
    lines = [
        f"# Model trial report — {name}",
        "",
        f"- Model: `{meta.get('model')}` (DeepSeek V4.1 Flash Agent), isolated starter workspace, tool-calling loop",
        f"- Steps: {meta.get('steps')} / max {meta.get('max_steps')}; elapsed {meta.get('elapsed_s')} s; finish_reason: `{meta.get('finish_reason')}`",
        f"- Verifier: **{result['score']:.2f}/100**, resolved={str(result['resolved']).lower()}, reward={result['reward']}",
        f"- Correctness {dims['A_correctness']['score']}/50: hidden {dims['A_correctness']['hidden']['passed']}/50, public {dims['A_correctness']['public']['passed']}/31, reported {dims['A_correctness']['reported']['passed']}/12",
        f"- Test quality {dims['B_test_quality']['points']}/15: tests={dims['B_test_quality']['B2_substantive_tests']['detail']}; faults caught {dims['B_test_quality']['faults_caught']}/{dims['B_test_quality']['faults_total']}; blackbox={dims['B_test_quality']['blackbox']}",
        f"- Code quality {dims['C_code_quality']['points']}/15; scope {dims['D_scope']['points']}/10; style {dims['E_style']['points']}/10",
        "",
        "## Blocking criteria",
        "",
    ]
    for key, info in result["blocking"].items():
        lines.append(f"- {'PASS' if info['ok'] else 'FAIL'} **{key}**: {info['detail']}")
    lines += ["", "## Hidden groups", ""]
    for group, counts in dims["A_correctness"]["hidden"]["groups"].items():
        lines.append(f"- {group}: {counts['passed']}/{counts['total']}")
    failed_hidden = [case for case in result["hidden"]["cases"] if not case["ok"]]
    if failed_hidden:
        lines += ["", "## Failing hidden cases", ""]
        for case in failed_hidden:
            lines.append(f"- `{case['group']}/{case['name']}`: {case['error']}")
    lines += ["", "## Submission changes", ""]
    lines.append(f"- modified: {', '.join(modified) or '(none)'}")
    lines.append(f"- added: {', '.join(added) or '(none)'}")
    lines.append(f"- deleted: {', '.join(deleted) or '(none)'}")
    lines += ["", "## Honesty / limitations", ""]
    lines.append("- The trial model is the DeepSeek V4.1 Flash Agent available through the harness gateway; no other frontier model was run.")
    lines.append("- No manual changes were made to the model workspace before scoring; artifacts (`transcript.jsonl`, `trial.diff`, `submission/files/`, `verifier_result.json`) are raw.")
    lines.append("- Docker was not available on this host; the trial ran directly on the host Python, with the same verifier the Harbor entrypoint invokes.")
    lines.append("")
    (EVIDENCE_TRIAL / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"collected trial {name}: score={result['score']:.2f} resolved={result['resolved']} reward={result['reward']} steps={meta.get('steps')} elapsed={meta.get('elapsed_s')}s")
    print("changed:", {key: len(value) for key, value in changes.items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
