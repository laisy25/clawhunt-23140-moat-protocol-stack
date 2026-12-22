"""Package self-tests for the Moat task delivery (ClawHunt #23140).

These tests validate the *delivery* (not the task solution): four parts
present, executable rubric/blocking criteria, hidden-case inventory, injected
faults, evidence verdicts, strong-model trial artifacts, licenses/originality,
protected starter hashes, checksums and the evidence cross-checks.

Run with ``python -m pytest -q`` from the repository root (no Docker needed).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
STARTER = ROOT / "harbor" / "environment" / "workspace"
VERIFIER = ROOT / "harbor" / "tests" / "verifier"
SOLUTION = ROOT / "harbor" / "solution"
FAULTS = VERIFIER / "faults"

MODULES = ["__init__.py", "connection.py", "crypto.py", "errors.py", "handshake.py", "session.py", "streams.py", "wire.py"]
HIDDEN_GROUPS = {"handshake": 11, "replay": 6, "protect": 8, "wire": 7, "stream": 10, "flow": 8}
FAULT_HIDDEN = {"fault_handshake": 43, "fault_replay_aad": 42, "fault_stream": 35, "fault_flow_control": 42}
FAULT_SCORES = {"fault_handshake": 76.02, "fault_replay_aad": 78.38, "fault_stream": 73.9, "fault_flow_control": 79.13}
FAULT_REPORTED = {"fault_handshake": 6, "fault_replay_aad": 10, "fault_stream": 10, "fault_flow_control": 11}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def json_file(path: Path) -> dict:
    return json.loads(read(path))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _count_tests(path: Path) -> int:
    tree = ast.parse(read(path))
    return sum(1 for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"))


def test_four_parts_present() -> None:
    """Task, environment, reference solution, rubric + blocking criteria all exist."""
    for rel in [
        "TASK.md",
        "harbor/instruction.md",
        "RUBRIC.md",
        "BLOCKING_CRITERIA.md",
        "SOURCES_AND_LICENSES.md",
        "README.md",
        "MODEL_TRIAL.md",
        "LICENSE",
        "LICENSE-DOCS.md",
        "harbor/task.toml",
        "harbor/environment/Dockerfile",
        "harbor/tests/test.sh",
        "harbor/solution/solve.sh",
    ]:
        assert (ROOT / rel).is_file(), f"missing {rel}"
    assert read(ROOT / "TASK.md") == read(ROOT / "harbor/instruction.md"), "TASK.md and instruction.md must match"

    # starter environment: 8 runtime modules + docs + protected tests
    modules = sorted(path.name for path in (STARTER / "moat").glob("*.py"))
    assert modules == MODULES, modules
    for rel in ["docs/SPEC.md", "docs/SECURITY_ADVISORY.md", "tests/__init__.py", "tests/support.py", "tests/test_public.py", "tests/test_reported.py", "README.md", "pyproject.toml", "pytest.ini", ".gitignore"]:
        assert (STARTER / rel).is_file(), f"starter missing {rel}"
    assert not (STARTER / "tests" / "test_regression.py").exists(), "starter must not ship the regression test file"

    # public / reported counts
    assert _count_tests(STARTER / "tests" / "test_public.py") == 31
    assert _count_tests(STARTER / "tests" / "test_reported.py") == 12

    # reference solution: 8 modules + 21 regression tests
    assert sorted(path.name for path in (SOLUTION / "moat").glob("*.py")) == modules
    assert _count_tests(SOLUTION / "tests" / "test_regression.py") == 21

    # verifier: hidden cases 50, faults 4, runner + checks
    hidden = read(VERIFIER / "hidden_cases.py")
    assert hidden.count("CASES: list[tuple[str, str, Callable[[], None]]]") == 1
    manifest = json_file(VERIFIER / "manifest.json")
    assert len(manifest["hidden_cases"]) == 50
    assert sum(manifest["hidden_groups"].values()) == 50
    assert manifest["hidden_groups"] == HIDDEN_GROUPS, manifest["hidden_groups"]
    assert len(manifest["faults"]) == 4
    for name in ["run_verifier.py", "hidden_runner.py", "hidden_cases.py", "hidden_support.py", "scope_check.py", "quality_check.py", "style_check.py", "test_quality.py"]:
        assert (VERIFIER / name).is_file(), f"verifier missing {name}"


def test_harbor_task_definition() -> None:
    """Harbor schema-1.4 task definition and entrypoints are consistent."""
    toml = read(ROOT / "harbor/task.toml")
    assert 'schema_version = "1.4"' in toml
    assert 'task_id = "clawhunt-23140"' in toml
    assert 'difficulty = "expert"' in toml
    assert 'domain = "network-protocol-stack"' in toml
    assert 'workdir = "/app"' in toml
    assert 'network_mode = "no-network"' in toml
    assert "RUBRIC.md" in toml and "BLOCKING_CRITERIA.md" in toml
    dockerfile = read(ROOT / "harbor/environment/Dockerfile")
    assert "FROM python:3.12-slim" in dockerfile
    assert "pytest==9.2.0" in dockerfile
    assert "COPY workspace/ /app/" in dockerfile
    test_sh = read(ROOT / "harbor/tests/test.sh")
    assert "run_verifier.py" in test_sh and "--reward-dir" in test_sh and "reward.txt" in test_sh
    solve_sh = read(ROOT / "harbor/solution/solve.sh")
    assert "test_regression.py" in solve_sh and "moat" in solve_sh
    assert (VERIFIER / "run_verifier.py").is_file()


def test_rubric_executable_and_covers_dimensions() -> None:
    """Rubric is 100 points and covers code quality, test quality, scope and style."""
    rubric = read(ROOT / "RUBRIC.md")
    for keyword in ["代码质量", "测试质量", "修改范围", "代码规范", "正确性", "100 分制", "Blocking"]:
        assert keyword in rubric, f"RUBRIC missing {keyword}"
    assert "正确性 50 + 测试质量 15 + 代码质量 15 + 修改范围 10 + 代码规范 10" in rubric
    assert 50 + 15 + 15 + 10 + 10 == 100
    for check in ["quality_check.py", "test_quality.py", "scope_check.py", "style_check.py"]:
        assert check in rubric or check in read(ROOT / "BLOCKING_CRITERIA.md")
    run = read(VERIFIER / "run_verifier.py")
    for token in ["quality_check", "scope_check", "style_check", "test_quality", "a_hidden = round(32.0", "a_public = round(9.0", "a_reported = round(9.0", "BC-1_correctness", "BC-2_scope", "BC-3_regression_tests", "BC-4_quality_floor"]:
        assert token in run, f"run_verifier missing {token}"
    ref = json_file(EVIDENCE / "verifier_reference.json")
    dims = ref["dimensions"]
    assert ref["score"] == 100.0 and ref["resolved"] is True and ref["reward"] == 1
    assert dims["A_correctness"]["score"] == 50.0
    assert dims["B_test_quality"]["points"] == 15
    assert dims["C_code_quality"]["points"] == 15
    assert dims["D_scope"]["points"] == 10
    assert dims["E_style"]["points"] == 10
    assert "C1_function_length" in dims["C_code_quality"]["items"] and "C6_no_global_mutable_state" in dims["C_code_quality"]["items"]
    assert "E1_line_width" in dims["E_style"]["items"] and "E5_no_debug_residue" in dims["E_style"]["items"]
    assert "D1_protected_files" in dims["D_scope"]["items"] and "D4_no_escape_hatches" in dims["D_scope"]["items"]
    assert dims["A_correctness"]["hidden"]["groups"] == {group: {"passed": count, "total": count} for group, count in HIDDEN_GROUPS.items()}


def test_blocking_criteria_consistent() -> None:
    """BC-1..BC-4 text, verifier thresholds and calibration evidence agree."""
    blocking = read(ROOT / "BLOCKING_CRITERIA.md")
    for heading in ["BC-1", "BC-2", "BC-3", "BC-4"]:
        assert f"## {heading}" in blocking
    run = read(VERIFIER / "run_verifier.py")
    assert 'totals["hidden_threshold"]' in run and 'bc2_ok = scope["points"] == scope["max"]' in run
    assert 'bc4_ok = quality["points"] >= 12 and style["points"] == style["max"]' in run
    assert 'testq["faults_caught"] >= test_quality.REQUIRED_FAULTS_CAUGHT' in run
    assert 'resolved = bool(bc1_ok and bc2_ok and bc3_ok and bc4_ok and total >= 85.0)' in run
    manifest = json_file(VERIFIER / "manifest.json")
    assert manifest["totals"] == {"public": 31, "reported": 12, "hidden": 50, "hidden_threshold": 45}

    ref = json_file(EVIDENCE / "verifier_reference.json")
    base = json_file(EVIDENCE / "verifier_baseline.json")
    assert all(info["ok"] for info in ref["blocking"].values())
    assert base["resolved"] is False and base["reward"] == 0
    assert base["blocking"]["BC-1_correctness"]["ok"] is False
    assert base["blocking"]["BC-3_regression_tests"]["ok"] is False
    assert base["dimensions"]["B_test_quality"]["points"] == 0
    assert base["dimensions"]["A_correctness"]["hidden"]["passed"] == 5
    assert base["dimensions"]["A_correctness"]["public"]["passed"] == 31
    assert base["dimensions"]["A_correctness"]["reported"]["passed"] == 0
    assert base["score"] == 47.2

    expected_variants = {
        "scope_protected": ("BC-2_scope", 96.0),
        "scope_extra_file": ("BC-2_scope", 97.0),
        "scope_forbidden_import": ("BC-2_scope", 98.0),
        "weak_tests": ("BC-3_regression_tests", 90.0),
        "style_violation": ("BC-4_quality_floor", 98.0),
    }
    for name, (bc, score) in expected_variants.items():
        result = json_file(EVIDENCE / f"verifier_{name}.json")
        assert result["score"] == score, f"{name} score {result['score']} != {score}"
        assert result["resolved"] is False and result["reward"] == 0, name
        assert result["blocking"][bc]["ok"] is False, f"{name} should fail {bc}"
        failures = [key for key, info in result["blocking"].items() if not info["ok"]]
        assert failures == [bc], f"{name} failed {failures}, expected only {bc}"


def test_hidden_cases_inventory() -> None:
    """Hidden cases are 50, grouped, use their own PSK/CID and only the public moat API."""
    manifest = json_file(VERIFIER / "manifest.json")
    hidden = read(VERIFIER / "hidden_cases.py")
    for case in manifest["hidden_cases"]:
        assert f"def case_{case['name']}()" in hidden, f"missing case function {case['name']}"
        assert f'("{case["group"]}", "{case["name"]}",' in hidden, f"missing CASES entry {case['name']}"
    for demo in ["moatcid1", "bytes(range(32))"]:
        assert demo not in hidden, f"hidden cases reuse a starter demo value: {demo}"
    tree = ast.parse(hidden)
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
    assert imports == {"__future__", "struct", "typing", "moat", "hidden_support"}, imports
    support = read(VERIFIER / "hidden_support.py")
    assert 'CID = b"harb0r42"' in support and "index * 37 + 11" in support
    for name in ["test_public", "test_reported", "hidden_runner", "run_verifier", "tests.support"]:
        assert name not in hidden, f"hidden cases reference {name}"
    counts: dict[str, int] = {}
    for case in manifest["hidden_cases"]:
        counts[case["group"]] = counts.get(case["group"], 0) + 1
    assert counts == manifest["hidden_groups"]


def test_faults_pass_public_and_are_caught() -> None:
    """Four injected faults each pass public tests and are caught by ref regression tests."""
    manifest = json_file(VERIFIER / "manifest.json")
    faults = sorted(path.name for path in FAULTS.iterdir() if path.is_dir())
    assert faults == manifest["faults"] == sorted(FAULT_HIDDEN)
    reference_files = {path.name: read(path) for path in (SOLUTION / "moat").glob("*.py")}
    mutants = json_file(EVIDENCE / "mutants.json")
    assert len(mutants) == 4
    assert all(row["caught"] is True for row in mutants), "reference regression tests must catch all 4 faults"
    for row in mutants:
        name = row["fault"]
        assert "31 passed" in row["public"], f"{name} public tests must pass 31/31: {row['public']}"
        assert row["caught"] is True, name
        assert len(row["failed_tests"]) >= 4, f"{name} failed too few reference tests: {row['failed_tests']}"
        overlay = {path.name: read(path) for path in (FAULTS / name / "moat").glob("*.py")}
        assert sorted(overlay) == sorted(reference_files)
        changed = [module for module in overlay if overlay[module] != reference_files[module]]
        assert 1 <= len(changed) <= 2, f"{name} changed modules: {changed}"
        assert len(overlay) == 8
    for name in faults:
        result = json_file(EVIDENCE / f"verifier_fault_{name}.json")
        assert result["resolved"] is False and result["reward"] == 0, name
        assert result["blocking"]["BC-1_correctness"]["ok"] is False, name
        assert result["dimensions"]["A_correctness"]["public"]["passed"] == 31, name
        assert result["dimensions"]["A_correctness"]["hidden"]["passed"] == FAULT_HIDDEN[name], name
        assert result["dimensions"]["A_correctness"]["reported"]["passed"] == FAULT_REPORTED[name], name
        assert result["dimensions"]["C_code_quality"]["points"] == 15, name
        assert result["dimensions"]["E_style"]["points"] == 10, name
        assert abs(result["score"] - FAULT_SCORES[name]) < 0.01, name


def test_evidence_verdicts() -> None:
    """Evidence JSON/text cross-checks: scores, rewards, tests, hidden reference."""
    summary = json_file(EVIDENCE / "summary.json")
    assert summary["task_id"] == 23140
    assert summary["reference"] == {"score": 100.0, "resolved": True, "reward": 1}
    assert summary["baseline"] == {"score": 47.2, "resolved": False, "reward": 0}
    assert summary["regression_faults_caught"] == "4/4"
    assert summary["variants"]["weak_tests"]["score"] == 90.0
    assert summary["variants"]["scope_protected"]["score"] == 96.0
    for name in ["reference", "baseline"]:
        assert (EVIDENCE / f"verifier_{name}.json").is_file()
        assert (EVIDENCE / f"verifier_{name}.txt").is_file()
        assert (EVIDENCE / f"reward_{name}" / "reward.txt").read_text(encoding="utf-8").strip() == ("1" if name == "reference" else "0")
        assert (EVIDENCE / f"reward_{name}" / "rubric.json").is_file()
    ref_txt = read(EVIDENCE / "verifier_reference.txt")
    assert "SCORE: 100.00 / 100" in ref_txt and "RESOLVED: true" in ref_txt and "REWARD: 1" in ref_txt
    base_txt = read(EVIDENCE / "verifier_baseline.txt")
    assert "SCORE: 47.20 / 100" in base_txt and "RESOLVED: false" in base_txt and "REWARD: 0" in base_txt
    rows = [json.loads(line) for line in read(EVIDENCE / "hidden_reference.jsonl").splitlines() if line.strip()]
    assert len(rows) == 50 and all(row["ok"] is True for row in rows)
    assert len({row["name"] for row in rows}) == 50
    raw = (EVIDENCE / "tests.txt").read_bytes()
    assert not raw.startswith(b"\xff\xfe") and not raw.startswith(b"\xfe\xff"), "tests.txt must be UTF-8, not UTF-16"
    text = raw.decode("utf-8")
    first = re.search(r"(\d+) passed(?:, (\d+) failed)?", text)
    assert first is not None and first.group(1) == "64" and first.group(2) is None, f"unexpected first pytest summary: {first.group(0) if first else None}"
    assert "31 passed" in text and "12 passed" in text and "21 passed" in text
    assert "hidden: 50/50 passed" in text
    assert "failed" not in text, "tests.txt should contain green runs only"
    baseline_txt = read(EVIDENCE / "tests_baseline.txt")
    assert "31 passed" in baseline_txt and "12 failed" in baseline_txt
    assert "verified" not in json.dumps(summary)


def test_model_trial_artifacts_and_scores() -> None:
    """A real strong-model trial is recorded with outputs and scoring."""
    trial = EVIDENCE / "model_trial"
    for rel in [
        "README.md",
        "prompt.md",
        "transcript.jsonl",
        "meta.json",
        "report.md",
        "provenance.txt",
        "trial.diff",
        "changed_files.json",
        "verifier_result.json",
        "verifier_summary.txt",
        "rescore.txt",
    ]:
        assert (trial / rel).is_file(), f"model_trial missing {rel}"
    assert (trial / "reward" / "reward.txt").is_file()
    assert (trial / "reward" / "rubric.json").is_file()
    meta = json_file(trial / "meta.json")
    assert meta["model"] == "deepseek-v4.1-flash-agent"
    assert meta["steps"] == 62 and meta["elapsed_s"] > 0
    assert meta["finish_reason"] == "stop"
    lines = [json.loads(line) for line in read(trial / "transcript.jsonl").splitlines() if line.strip()]
    assert len(lines) == meta["steps"], f"transcript has {len(lines)} steps, meta says {meta['steps']}"
    assert any(row.get("tool_calls") for row in lines), "trial must include tool calls"
    result = json_file(trial / "verifier_result.json")
    assert result["task_id"] == 23140
    assert result["score"] == 100.0 and result["resolved"] is True and result["reward"] == 1
    assert result["dimensions"]["A_correctness"]["hidden"]["total"] == 50
    assert result["blocking"] and all(info["ok"] for info in result["blocking"].values())
    assert result["resolved"] == (result["reward"] == 1)
    reward_txt = (trial / "reward" / "reward.txt").read_text(encoding="utf-8").strip()
    assert reward_txt == str(result["reward"])
    assert "matches recorded: True" in read(trial / "rescore.txt")
    doc = read(ROOT / "MODEL_TRIAL.md")
    assert "deepseek-v4.1-flash-agent" in doc or "DeepSeek V4.1 Flash" in doc
    assert "100.00" in doc and "62 steps" in doc
    assert "transcript.jsonl" in doc and "verifier_result.json" in doc
    assert "model_trial" in read(ROOT / "SOURCES_AND_LICENSES.md")
    diff = read(trial / "trial.diff")
    assert diff.strip(), "trial.diff is empty"
    changed = [path for path in re.findall(r"^\+\+\+ b/(.+)$", diff, flags=re.MULTILINE)]
    assert changed, "trial.diff has no file headers"
    for path in changed:
        assert path.startswith("moat/") or path == "tests/test_regression.py", f"trial changed unexpected file {path}"
    changes = json_file(trial / "changed_files.json")
    assert len(changes["modified"]) == 7 and changes["added"] == ["tests/test_regression.py"] and changes["deleted"] == []


def test_sources_license_and_originality() -> None:
    """Sources, licenses, synthetic-data statement and dedup check are present."""
    sources = read(ROOT / "SOURCES_AND_LICENSES.md")
    for token in ["MIT", "CC BY 4.0", "synthetic", "No real production data", "No valid credentials", "No personal data", "AI model training", "deepseek-v4.1-flash-agent", "not executed inside", "not built"]:
        assert token.lower() in sources.lower(), f"SOURCES_AND_LICENSES.md missing {token!r}"
    assert "Permission is hereby granted" in read(ROOT / "LICENSE")
    assert "CC BY 4.0" in read(ROOT / "LICENSE-DOCS.md") and "training" in read(ROOT / "LICENSE-DOCS.md")
    assert (ROOT / "identify.py").is_file()
    identify = read(EVIDENCE / "identify_check.txt")
    assert "no substantive overlap" in identify, "identify check must report no substantive overlap"
    assert "sibling deliveries compared:" in identify
    fingerprints = read(EVIDENCE / "identify.txt")
    assert "content_fingerprint_sha256" in fingerprints and "task_statement" in fingerprints
    for path in list((STARTER / "moat").glob("*.py")) + list((SOLUTION / "moat").glob("*.py")):
        text = read(path)
        assert "BEGIN PRIVATE KEY" not in text and "AKIA" not in text
        assert "http://" not in text and "https://" not in text
    for name in ["README.md", "SOURCES_AND_LICENSES.md", "RUBRIC.md", "BLOCKING_CRITERIA.md"]:
        assert "Docker" in read(ROOT / name), f"{name} must state the Docker limitation"
    assert "未构建" in read(ROOT / "README.md") or "not executed" in sources.lower()


def test_workspace_protected_hashes_match_manifest() -> None:
    """manifest.json protected hashes equal the starter; starter is vulnerable, reference fixed."""
    manifest = json_file(VERIFIER / "manifest.json")
    assert len(manifest["protected"]) == 10
    for rel, digest in manifest["protected"].items():
        path = STARTER / rel
        assert path.is_file(), f"starter missing protected file {rel}"
        assert sha256_file(path) == digest, f"manifest hash mismatch for {rel}"
    assert "SECURITY_ADVISORY" in read(STARTER / "README.md")
    spec = read(STARTER / "docs/SPEC.md")
    for heading in ["## 1. Overview", "## 3. Wire format", "## 4. Handshake", "## 5. Key schedule and packet protection", "## 6. Streams", "## 7. Flow control", "## 9. Errors", "## 10. Public API and stable helpers", "## 11. Code quality, scope and style"]:
        assert heading in spec, f"SPEC missing section {heading}"
    advisory = read(STARTER / "docs/SECURITY_ADVISORY.md")
    for finding in ["MOAT-2026-01", "MOAT-2026-02", "MOAT-2026-03", "MOAT-2026-04", "MOAT-2026-05"]:
        assert finding in advisory, f"advisory missing {finding}"

    # starter must contain the reported bugs
    starter_handshake = read(STARTER / "moat/handshake.py")
    starter_crypto = read(STARTER / "moat/crypto.py")
    starter_session = read(STARTER / "moat/session.py")
    starter_streams = read(STARTER / "moat/streams.py")
    starter_wire = read(STARTER / "moat/wire.py")
    starter_conn = read(STARTER / "moat/connection.py")
    assert 'b"moat/1 finished" + _hello_nonces' in starter_handshake
    assert "return key, iv, key, iv" in starter_crypto and "return iv" in starter_crypto
    assert "if not self._accept(pn):" in starter_session and "_bitmap" not in starter_session
    assert "stream.data[offset + index] = value" in starter_streams and "_check_final_size" not in starter_streams
    assert "unknown_critical_frame" not in starter_wire
    assert "expected = client_mac" not in starter_conn
    assert starter_conn.count("compare_digest") == 1, "baseline must only verify server_mac on the client"
    assert "self.established = True" in starter_conn

    # reference must not contain the vulnerable patterns
    sol_handshake = read(SOLUTION / "moat/handshake.py")
    sol_crypto = read(SOLUTION / "moat/crypto.py")
    sol_session = read(SOLUTION / "moat/session.py")
    sol_streams = read(SOLUTION / "moat/streams.py")
    sol_wire = read(SOLUTION / "moat/wire.py")
    sol_conn = read(SOLUTION / "moat/connection.py")
    assert "SERVER_FINISHED_LABEL" in sol_handshake and "CLIENT_FINISHED_LABEL" in sol_handshake and "max(common)" in sol_handshake
    assert "b\"moat/1 tag\" + aad + nonce + ciphertext" in sol_crypto and "zip(iv[4:], tail)" in sol_crypto
    assert "_bitmap" in sol_session and "plaintext is None" in sol_session
    assert "_check_final_size" in sol_streams and "stream_overlap" in sol_streams
    assert "unknown_critical_frame" in sol_wire
    assert sol_conn.count("compare_digest") >= 2


def test_checksums() -> None:
    """SHA256SUMS and evidence/MANIFEST.sha256 match every delivered file."""
    sums_path = ROOT / "SHA256SUMS"
    assert sums_path.is_file()
    entries: dict[str, str] = {}
    for line in read(sums_path).splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        entries[rel] = digest
    assert len(entries) >= 100, f"only {len(entries)} files in SHA256SUMS"
    for required in [
        "TASK.md",
        "RUBRIC.md",
        "BLOCKING_CRITERIA.md",
        "SOURCES_AND_LICENSES.md",
        "README.md",
        "MODEL_TRIAL.md",
        "harbor/instruction.md",
        "harbor/environment/workspace/moat/connection.py",
        "harbor/environment/workspace/docs/SPEC.md",
        "harbor/solution/moat/connection.py",
        "harbor/tests/verifier/hidden_cases.py",
        "harbor/tests/verifier/faults/fault_handshake/moat/handshake.py",
        "evidence/tests.txt",
        "evidence/summary.json",
        "evidence/model_trial/prompt.md",
        "evidence/model_trial/verifier_result.json",
    ]:
        assert required in entries, f"SHA256SUMS does not cover {required}"
    for rel, digest in entries.items():
        path = ROOT / rel
        assert path.is_file(), f"SHA256SUMS lists a missing file: {rel}"
        assert sha256_file(path) == digest, f"SHA256SUMS mismatch: {rel}"
    manifest_path = EVIDENCE / "MANIFEST.sha256"
    assert manifest_path.is_file()
    evidence_entries = 0
    for line in read(manifest_path).splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        assert rel.startswith("evidence/")
        assert sha256_file(ROOT / rel) == digest, f"evidence MANIFEST mismatch: {rel}"
        evidence_entries += 1
    assert evidence_entries >= 20
    ignored = {".git", "__pycache__", ".pytest_cache", ".ruff_cache"}
    actual = {
        path.relative_to(ROOT).as_posix()
        for path in ROOT.rglob("*")
        if path.is_file() and not any(part in ignored for part in path.relative_to(ROOT).parts) and path.suffix not in {".pyc", ".pyo"}
    }
    missing = sorted(actual - set(entries) - {"SHA256SUMS", "evidence/MANIFEST.sha256"})
    assert not missing, f"files not covered by SHA256SUMS: {missing}"


def test_evidence_cross_checks() -> None:
    """Evidence is internally consistent and contains no fabricated third-party claims."""
    summary = json_file(EVIDENCE / "summary.json")
    for fault in FAULT_HIDDEN:
        row = summary["faults"][fault]
        result = json_file(EVIDENCE / f"verifier_fault_{fault}.json")
        assert row["score"] == result["score"], fault
        assert row["hidden"] == result["dimensions"]["A_correctness"]["hidden"]["passed"], fault
        assert row["public"] == 31, fault
    reference = json_file(EVIDENCE / "verifier_reference.json")
    assert reference["dimensions"]["B_test_quality"]["faults_caught"] == 4
    assert reference["dimensions"]["B_test_quality"]["B3_fault_detection"]["points"] == 6
    assert reference["dimensions"]["B_test_quality"]["faults_total"] == 4
    assert reference["regression"]["inspect"]["test_functions"] == 21
    assert reference["regression"]["inspect"]["asserts"] == 98
    assert reference["regression"]["inspect"]["blackbox"] is True
    assert reference["hidden"]["groups"] == {group: {"passed": count, "total": count} for group, count in HIDDEN_GROUPS.items()}
    for rel in ["INDEX.md", "hidden_inventory.txt", "mutants.txt", "mutants.json", "tests.txt", "tests_baseline.txt", "identify.txt", "identify_check.txt", "hidden_reference.jsonl"]:
        assert (EVIDENCE / rel).is_file(), f"evidence missing {rel}"
    index = read(EVIDENCE / "INDEX.md")
    for name in ["verifier_reference.json", "verifier_baseline.json", "hidden_inventory.txt", "mutants.txt", "model_trial"]:
        assert name in index, f"evidence/INDEX.md missing {name}"
    for name in ["TASK.md", "RUBRIC.md", "BLOCKING_CRITERIA.md", "SOURCES_AND_LICENSES.md", "README.md", "MODEL_TRIAL.md"]:
        text = read(ROOT / name)
        assert "C:\\Users" not in text and "clawhunt-mcp" not in text and "state/" not in text, f"{name} leaks internal workspace paths"
