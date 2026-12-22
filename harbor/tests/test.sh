#!/bin/bash
# Harbor verifier entrypoint for ClawHunt #23140 (Moat protocol-stack
# security-patching task).  In shared mode Harbor uploads this tests/ directory
# to /tests and runs the script in the task environment with the agent
# workspace at /app.
# Scoring: 100-point rubric (correctness / test quality / code quality / scope /
# style) + 4 blocking criteria; reward is 1 only when resolved.
set -euo pipefail

TESTS_DIR="${TESTS_DIR:-/tests}"
APP_DIR="${APP_DIR:-/app}"
LOG_DIR="${VERIFIER_LOG_DIR:-/logs/verifier}"
RUBRIC_JSON="$LOG_DIR/rubric.json"
mkdir -p "$LOG_DIR"

export PYTHONDONTWRITEBYTECODE=1
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

echo "Moat #23140 verifier: app=$APP_DIR tests=$TESTS_DIR logs=$LOG_DIR"

set +e
python "$TESTS_DIR/verifier/run_verifier.py" \
  --submission "$APP_DIR" \
  --out "$RUBRIC_JSON" \
  --reward-dir "$LOG_DIR"
status=$?
set -e

if [ "$status" -ne 0 ] || [ ! -f "$LOG_DIR/reward.txt" ]; then
  echo "verifier did not complete cleanly (status=$status); writing reward 0" >&2
  echo 0 > "$LOG_DIR/reward.txt"
fi

echo "rubric: $RUBRIC_JSON"
echo "reward: $(cat "$LOG_DIR/reward.txt")"
