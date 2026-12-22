#!/usr/bin/env python
"""Generate harbor/tests/verifier/manifest.json for the Moat task.

The manifest records the protected starter files (SHA-256), the import
whitelist, the injected-fault list and the hidden-case inventory so the
verifier can run without importing the task or the hidden cases.

Usage (from the repository root)::

    python scripts/make_manifest.py
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STARTER = ROOT / "harbor" / "environment" / "workspace"
VERIFIER = ROOT / "harbor" / "tests" / "verifier"
MANIFEST = VERIFIER / "manifest.json"

PROTECTED = [
    ".gitignore",
    "pytest.ini",
    "pyproject.toml",
    "README.md",
    "docs/SPEC.md",
    "docs/SECURITY_ADVISORY.md",
    "tests/__init__.py",
    "tests/support.py",
    "tests/test_public.py",
    "tests/test_reported.py",
]

ALLOWED_IMPORTS = [
    "__future__",
    "dataclasses",
    "hashlib",
    "hmac",
    "os",
    "struct",
    "typing",
]

TOTALS = {"public": 31, "reported": 12, "hidden": 50, "hidden_threshold": 45}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hidden_inventory() -> list[dict[str, str]]:
    """Extract the ``CASES`` inventory from hidden_cases.py without importing it."""
    source = (VERIFIER / "hidden_cases.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    cases: list[dict[str, str]] = []
    for node in tree.body:
        value = None
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "CASES" for target in node.targets):
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "CASES":
            value = node.value
        else:
            continue
        if value is not None:
            if not isinstance(value, ast.List):
                raise SystemExit("CASES is not a list literal")
            for element in value.elts:
                if not isinstance(element, ast.Tuple) or len(element.elts) != 3:
                    raise SystemExit("CASES elements must be (group, name, fn) tuples")
                group, name = element.elts[0], element.elts[1]
                if not (isinstance(group, ast.Constant) and isinstance(name, ast.Constant)):
                    raise SystemExit("CASES group/name must be string constants")
                cases.append({"group": str(group.value), "name": str(name.value)})
    if len(cases) != TOTALS["hidden"]:
        raise SystemExit(f"expected {TOTALS['hidden']} hidden cases, found {len(cases)}")
    return cases


def main() -> None:
    missing = [rel for rel in PROTECTED if not (STARTER / rel).is_file()]
    if missing:
        raise SystemExit(f"missing protected starter files: {missing}")
    protected = {rel: sha256_file(STARTER / rel) for rel in PROTECTED}
    faults = sorted(path.name for path in (VERIFIER / "faults").iterdir() if path.is_dir())
    if len(faults) != 4:
        raise SystemExit(f"expected 4 injected faults, found {faults}")
    cases = hidden_inventory()
    groups: dict[str, int] = {}
    for case in cases:
        groups[case["group"]] = groups.get(case["group"], 0) + 1
    manifest = {
        "task_id": 23140,
        "runtime": "moat",
        "protected": protected,
        "allowed_write": ["moat/", "tests/test_regression.py"],
        "allowed_imports": ALLOWED_IMPORTS,
        "faults": faults,
        "totals": TOTALS,
        "hidden_groups": groups,
        "hidden_cases": cases,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"manifest: {len(protected)} protected files, {len(cases)} hidden cases in {len(groups)} groups, {len(faults)} faults")
    print("groups:", groups)


if __name__ == "__main__":
    main()
