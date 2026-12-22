#!/bin/bash
# Reference solution entrypoint (Harbor oracle agent).
# Harbor copies solution/ to /solution and runs this script in the task workdir.
set -euo pipefail

SOLUTION_DIR="${SOLUTION_DIR:-/solution}"
APP_DIR="${APP_DIR:-/app}"

cp "$SOLUTION_DIR"/moat/*.py "$APP_DIR/moat/"
cp "$SOLUTION_DIR/tests/test_regression.py" "$APP_DIR/tests/test_regression.py"

echo "Moat reference solution applied to $APP_DIR"
