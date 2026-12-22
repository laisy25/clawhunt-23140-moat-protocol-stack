#!/usr/bin/env python
"""Run the hidden acceptance cases against a Moat submission workspace.

Writes one JSON line per case to ``--out`` (flushed immediately), so a hard
timeout in the caller still preserves the results of cases that completed.
The submission under test is isolated in a subprocess by ``run_verifier.py``;
this runner only imports the public ``moat`` package and the hidden cases.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from typing import Any


def run_case(fn: Any, timeout: float = 15.0) -> tuple[bool, str]:
    """Run one case in a daemon thread so a hang cannot stall the whole run."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001 - report every failure kind
            box["ok"] = False
            box["error"] = f"{type(exc).__name__}: {str(exc).strip()[:400]}"
        else:
            box["ok"] = True

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return False, f"TimeoutError: case did not finish within {timeout:.0f}s"
    return bool(box.get("ok")), str(box.get("error", ""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", default="", help="optional comma-separated group filter")
    args = parser.parse_args()

    workspace = os.path.abspath(args.workspace)
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, here)
    sys.path.insert(0, workspace)
    import hidden_cases  # noqa: PLC0415 - imported after sys.path setup

    groups = {group for group in args.only.split(",") if group}
    selected = [case for case in hidden_cases.CASES if not groups or case[0] in groups]
    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    passed = 0
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        for group, name, fn in selected:
            start = time.time()
            ok, error = run_case(fn)
            passed += 1 if ok else 0
            row = {
                "group": group,
                "name": name,
                "ok": ok,
                "error": error,
                "ms": round((time.time() - start) * 1000),
            }
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            handle.flush()
    print(f"hidden: {passed}/{len(selected)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
