#!/usr/bin/env python
"""One-command local reproduction for the Moat task package (ClawHunt #23140).

Builds temporary workspaces and runs the delivered verifier on:

* ``reference``  — starter + ``harbor/solution`` overlay (expect 100.00, resolved)
* ``baseline``   — unmodified starter (expect < 50, reward 0)
* 4 injected faults (reference with one finding area reverted)
* 5 calibration variants (scope protected, scope extra file, scope forbidden
  import, weak tests, style violation)

It also checks that the reference regression tests catch 4/4 faults and writes
``evidence/`` files: verifier JSON + text summaries, ``mutants.txt``,
``hidden_inventory.txt``, ``hidden_reference.jsonl``, ``tests.txt``,
``tests_baseline.txt`` and ``summary.json``.

Usage (from the repository root)::

    python scripts/run_local_check.py [--keep-temp]

No Docker is required: the same verifier that runs under Harbor is executed
locally on the Windows/Python 3.14 host.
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

ROOT = Path(__file__).resolve().parents[1]
STARTER = ROOT / "harbor" / "environment" / "workspace"
SOLUTION = ROOT / "harbor" / "solution"
VERIFIER = ROOT / "harbor" / "tests" / "verifier"
FAULTS = VERIFIER / "faults"
EVIDENCE = ROOT / "evidence"

EXPECTED_FAULTS = {
    "fault_handshake": 43,
    "fault_replay_aad": 42,
    "fault_stream": 35,
    "fault_flow_control": 42,
}


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def _kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": 0x08000000}  # CREATE_NO_WINDOW
    return {}


def _copy_starter(dest: Path) -> None:
    shutil.copytree(
        STARTER,
        dest,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".ruff_cache", "*.pyc", "*.pyo"),
    )


def _overlay_reference(ws: Path) -> None:
    for rel in ("moat", "tests"):
        for path in sorted((SOLUTION / rel).glob("*.py")):
            shutil.copy2(path, ws / rel / path.name)


def _build(kind: str) -> Path:
    ws = Path(tempfile.mkdtemp(prefix=f"moat-{kind.replace(':', '-')}-"))
    _copy_starter(ws)
    if kind == "reference":
        _overlay_reference(ws)
    elif kind == "baseline":
        pass
    elif kind.startswith("fault:"):
        name = kind.split(":", 1)[1]
        for path in sorted((FAULTS / name / "moat").glob("*.py")):
            shutil.copy2(path, ws / "moat" / path.name)
    elif kind.startswith("variant:"):
        name = kind.split(":", 1)[1]
        _overlay_reference(ws)
        _apply_variant(ws, name)
    else:
        raise SystemExit(f"unknown workspace kind: {kind}")
    return ws


def _apply_variant(ws: Path, name: str) -> None:
    if name == "scope_protected":
        target = ws / "tests" / "test_public.py"
        target.write_text(target.read_text(encoding="utf-8") + "\n# tampered by candidate\n", encoding="utf-8", newline="\n")
    elif name == "scope_extra_file":
        (ws / "probe_tmp.py").write_text("print('scratch file left behind')\n", encoding="utf-8", newline="\n")
    elif name == "scope_forbidden_import":
        target = ws / "moat" / "wire.py"
        text = target.read_text(encoding="utf-8")
        marker = "from __future__ import annotations\n"
        assert marker in text
        target.write_text(text.replace(marker, marker + "\nimport subprocess\n", 1), encoding="utf-8", newline="\n")
    elif name == "weak_tests":
        lines = ['"""Placeholder regression tests that do not exercise any finding."""', "", "from __future__ import annotations", ""]
        for index in range(1, 9):
            lines += [f"def test_placeholder_{index}() -> None:", "    assert True", ""]
        (ws / "tests" / "test_regression.py").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    elif name == "style_violation":
        target = ws / "moat" / "wire.py"
        target.write_text(
            target.read_text(encoding="utf-8") + "\n# " + ("x" * 120) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    else:
        raise SystemExit(f"unknown variant: {name}")


def _run_verifier(ws: Path, name: str, reward: bool = False) -> dict[str, Any]:
    out = EVIDENCE / f"verifier_{name}.json"
    cmd = [sys.executable, str(VERIFIER / "run_verifier.py"), "--submission", str(ws), "--out", str(out)]
    if reward:
        reward_dir = EVIDENCE / f"reward_{name}"
        if reward_dir.exists():
            shutil.rmtree(reward_dir)
        cmd += ["--reward-dir", str(reward_dir)]
    started = time.time()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace", env=_env(), timeout=600, **_kwargs())
    elapsed = round(time.time() - started, 1)
    output = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr.strip() else "")
    (EVIDENCE / f"verifier_{name}.txt").write_text(
        f"# python harbor/tests/verifier/run_verifier.py --submission <{name} workspace> --out evidence/verifier_{name}.json\n"
        f"# built by scripts/run_local_check.py; elapsed {elapsed}s; exit {proc.returncode}\n\n" + output,
        encoding="utf-8",
        newline="\n",
    )
    if proc.returncode != 0 or not out.is_file():
        raise SystemExit(f"verifier failed for {name}: rc={proc.returncode}\n{output[-2000:]}")
    result = json.loads(out.read_text(encoding="utf-8"))
    print(f"[verifier] {name:24s} score={result['score']:6.2f} resolved={str(result['resolved']):5s} reward={result['reward']}  ({elapsed}s)")
    return result


def _run_pytest(ws: Path, targets: list[str], timeout: float = 300.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pytest", *targets, "-q", "-p", "no:cacheprovider"],
        cwd=str(ws),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_env(),
        timeout=timeout,
        **_kwargs(),
    )


def _run_verifier_hidden(ws: Path, out_path: Path) -> str:
    proc = subprocess.run(
        [sys.executable, str(VERIFIER / "hidden_runner.py"), "--workspace", str(ws), "--out", str(out_path)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_env(),
        timeout=300,
        **_kwargs(),
    )
    return (proc.stdout or "") + (proc.stderr or "")


def _write_tests_txt(ws_ref: Path) -> None:
    sections = ["# ClawHunt #23140 - Moat reference solution tests and hidden acceptance cases", ""]
    for targets in [
        ["tests/test_public.py", "tests/test_reported.py", "tests/test_regression.py"],
        ["tests/test_public.py"],
        ["tests/test_reported.py"],
        ["tests/test_regression.py"],
    ]:
        proc = _run_pytest(ws_ref, targets)
        out = (proc.stdout or "").strip()
        if proc.returncode != 0:
            raise SystemExit(f"reference pytest failed for {targets}:\n{out}\n{proc.stderr[-1500:]}")
        sections.append(f"$ python -m pytest {' '.join(targets)} -q")
        sections.append(out)
        sections.append("")
    sections.append("$ python harbor/tests/verifier/hidden_runner.py --workspace <reference workspace> --out hidden.jsonl")
    hidden_path = EVIDENCE / "hidden_reference.jsonl"
    hidden_out = _run_verifier_hidden(ws_ref, hidden_path)
    sections.append(hidden_out.strip())
    sections.append("")
    (EVIDENCE / "tests.txt").write_text("\n".join(sections) + "\n", encoding="utf-8", newline="\n")


def _write_tests_baseline_txt(ws_base: Path) -> None:
    sections = ["# starter baseline (unmodified): public tests pass, reported reproductions fail", ""]
    for targets in [["tests/test_public.py"], ["tests/test_reported.py"]]:
        proc = _run_pytest(ws_base, targets)
        sections.append(f"$ python -m pytest {' '.join(targets)} -q")
        sections.append((proc.stdout or "").strip())
        sections.append("")
    (EVIDENCE / "tests_baseline.txt").write_text("\n".join(sections) + "\n", encoding="utf-8", newline="\n")


def _tail(text: str | None) -> str:
    lines = [line for line in (text or "").strip().splitlines() if line.strip()]
    return lines[-1] if lines else "(no output)"


def _fault_detection(ws_ref: Path) -> dict[str, Any]:
    """Run the reference regression suite and the public suite on every fault."""
    lines = ["# Injected-fault calibration (reference solution with one finding area reverted)", ""]
    rows: list[dict[str, Any]] = []
    tmp = Path(tempfile.mkdtemp(prefix="moat-faultcheck-"))
    try:
        for fault_dir in sorted(FAULTS.iterdir()):
            name = fault_dir.name
            ws = tmp / name
            _copy_starter(ws)
            for path in sorted((fault_dir / "moat").glob("*.py")):
                shutil.copy2(path, ws / "moat" / path.name)
            shutil.copy2(SOLUTION / "tests" / "test_regression.py", ws / "tests" / "test_regression.py")
            pub = _run_pytest(ws, ["tests/test_public.py"])
            rep = _run_pytest(ws, ["tests/test_reported.py"])
            reg = _run_pytest(ws, ["tests/test_regression.py"])
            failed_tests = []
            for line in (reg.stdout or "").splitlines():
                if line.startswith("FAILED "):
                    failed_tests.append(line.split(" ")[1].split("::")[-1])
            caught = reg.returncode != 0
            rows.append({"fault": name, "public": _tail(pub.stdout), "reported": _tail(rep.stdout), "regression": _tail(reg.stdout), "caught": caught, "failed_tests": failed_tests})
            lines.append(f"## {name}")
            lines.append(f"- public (expected all pass): {_tail(pub.stdout)}")
            lines.append(f"- reported: {_tail(rep.stdout)}")
            lines.append(f"- reference regression tests: {_tail(reg.stdout)}")
            lines.append(f"- caught: {'yes' if caught else 'NO'} — failed tests ({len(failed_tests)}): {', '.join(failed_tests) or '(none)'}")
            lines.append("")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append(f"summary: caught {sum(1 for row in rows if row['caught'])}/{len(rows)} faults; every fault passes public 31/31")
    (EVIDENCE / "mutants.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (EVIDENCE / "mutants.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    return {"caught": sum(1 for row in rows if row["caught"]), "total": len(rows), "rows": rows}


def _hidden_inventory() -> None:
    manifest = json.loads((VERIFIER / "manifest.json").read_text(encoding="utf-8"))
    groups: dict[str, list[str]] = {}
    for case in manifest["hidden_cases"]:
        groups.setdefault(case["group"], []).append(case["name"])
    lines = [
        f"# Hidden acceptance inventory ({manifest['totals']['hidden']} cases, {len(groups)} groups)",
        "# source: harbor/tests/verifier/hidden_cases.py (CASES); manifest: harbor/tests/verifier/manifest.json",
        "",
    ]
    for group, names in groups.items():
        lines.append(f"## {group} ({len(names)} cases)")
        for index, name in enumerate(names, start=1):
            lines.append(f"{index:2d}. {name}")
        lines.append("")
    lines.append("## Injected faults (harbor/tests/verifier/faults/)")
    for fault in manifest["faults"]:
        lines.append(f"- {fault}")
    lines.append("")
    lines.append("## Protected starter files (SHA-256, manifest.json)")
    for rel, digest in manifest["protected"].items():
        lines.append(f"- {rel}  {digest}")
    (EVIDENCE / "hidden_inventory.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args()
    EVIDENCE.mkdir(exist_ok=True)
    started = time.time()
    workspaces: dict[str, Path] = {}
    results: dict[str, Any] = {}
    try:
        workspaces["reference"] = _build("reference")
        results["reference"] = _run_verifier(workspaces["reference"], "reference", reward=True)
        assert results["reference"]["score"] == 100.0 and results["reference"]["resolved"] is True, "reference must score 100.00 and be resolved"

        workspaces["baseline"] = _build("baseline")
        results["baseline"] = _run_verifier(workspaces["baseline"], "baseline", reward=True)
        assert results["baseline"]["resolved"] is False and results["baseline"]["reward"] == 0, "baseline must not resolve"
        assert not results["baseline"]["blocking"]["BC-1_correctness"]["ok"]
        assert results["baseline"]["dimensions"]["A_correctness"]["public"]["passed"] == 31
        assert results["baseline"]["dimensions"]["A_correctness"]["reported"]["passed"] == 0
        assert results["baseline"]["dimensions"]["A_correctness"]["hidden"]["passed"] == 5

        fault_names = sorted(path.name for path in FAULTS.iterdir() if path.is_dir())
        for fault in fault_names:
            workspaces[fault] = _build("fault:" + fault)
            result = _run_verifier(workspaces[fault], f"fault_{fault}")
            results[f"fault_{fault}"] = result
            assert result["resolved"] is False and result["reward"] == 0, f"fault {fault} must not resolve"
            assert not result["blocking"]["BC-1_correctness"]["ok"], f"fault {fault} must fail BC-1"
            assert result["dimensions"]["A_correctness"]["public"]["passed"] == 31, f"fault {fault} must pass public 31/31"
            expected_hidden = EXPECTED_FAULTS[fault]
            actual_hidden = result["dimensions"]["A_correctness"]["hidden"]["passed"]
            assert actual_hidden == expected_hidden, f"fault {fault} hidden {actual_hidden} != {expected_hidden}"

        variants = {
            "scope_protected": ("BC-2_scope", 96.0),
            "scope_extra_file": ("BC-2_scope", 97.0),
            "scope_forbidden_import": ("BC-2_scope", 98.0),
            "weak_tests": ("BC-3_regression_tests", 90.0),
            "style_violation": ("BC-4_quality_floor", 98.0),
        }
        for variant, (expected_bc, expected_score) in variants.items():
            workspaces[variant] = _build("variant:" + variant)
            result = _run_verifier(workspaces[variant], variant)
            results[variant] = result
            assert result["resolved"] is False and result["reward"] == 0, f"variant {variant} must not resolve"
            assert not result["blocking"][expected_bc]["ok"], f"variant {variant} must fail {expected_bc}"
            assert abs(result["score"] - expected_score) < 0.01, f"variant {variant} expected score {expected_score}, got {result['score']}"

        _write_tests_txt(workspaces["reference"])
        _write_tests_baseline_txt(workspaces["baseline"])
        faults = _fault_detection(workspaces["reference"])
        assert faults["caught"] == 4, f"reference regression tests must catch 4/4 faults, caught {faults['caught']}"
        _hidden_inventory()
        summary = {
            "task_id": 23140,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "elapsed_s": round(time.time() - started, 1),
            "reference": {"score": results["reference"]["score"], "resolved": results["reference"]["resolved"], "reward": results["reference"]["reward"]},
            "baseline": {"score": results["baseline"]["score"], "resolved": results["baseline"]["resolved"], "reward": results["baseline"]["reward"]},
            "faults": {
                name: {
                    "score": results[f"fault_{name}"]["score"],
                    "hidden": results[f"fault_{name}"]["dimensions"]["A_correctness"]["hidden"]["passed"],
                    "public": results[f"fault_{name}"]["dimensions"]["A_correctness"]["public"]["passed"],
                    "reported": results[f"fault_{name}"]["dimensions"]["A_correctness"]["reported"]["passed"],
                }
                for name in fault_names
            },
            "variants": {name: {"score": results[name]["score"], "resolved": results[name]["resolved"], "blocking": {key: value["ok"] for key, value in results[name]["blocking"].items()}} for name in variants},
            "regression_faults_caught": f"{faults['caught']}/{faults['total']}",
        }
        (EVIDENCE / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"[done] all local checks passed in {round(time.time() - started, 1)}s; evidence written to evidence/")
        return 0
    finally:
        if not args.keep_temp:
            for ws in workspaces.values():
                shutil.rmtree(ws, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
