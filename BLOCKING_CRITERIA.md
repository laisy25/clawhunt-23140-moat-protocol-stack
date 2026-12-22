# Moat blocking criteria (ClawHunt #23140)

A submission is **resolved** (`resolved = true`, `reward = 1`) only when all
four Blocking Criteria below pass **and** the 100-point rubric total is ≥ 85.
A failed BC still yields a diagnostic score but forces `reward = 0`.  All
criteria are machine-checked by `harbor/tests/verifier/run_verifier.py`; the
exact code paths are quoted in parentheses.

## BC-1 — 正确性 (correctness)

**Pass when** all three suites are green and the hidden suite clears the
threshold:

* `tests/test_public.py`: **31/31** passed, 0 failed, 0 errors, no timeout;
* `tests/test_reported.py`: **12/12** passed, 0 failed, 0 errors, no timeout;
* hidden acceptance: **≥ 45 / 50** cases pass.

(verifier: `bc1_ok = ... hidden_passed >= totals["hidden_threshold"]`)

The public suite is the regression barrier (the fix must not break existing
behaviour); the reported suite proves every advisory finding is fixed; the
hidden suite tests the root causes with a different PSK/connection id, nonces,
packet numbers, stream layouts and frame mixes.

## BC-2 — 修改范围 (scope)

**Pass when** the scope dimension is 10/10: protected files unchanged (D1),
only `moat/**` (`.py`) and `tests/test_regression.py` changed/added (D2), the
import whitelist respected (D3), and no wildcard imports / forbidden calls /
reflective attributes (D4).

(verifier: `bc2_ok = scope["points"] == scope["max"]`)

This prevents "fixing" the task by editing the tests, SPEC, advisory or
verifier, and prevents importing network/process/file modules into the stack.

## BC-3 — 回归测试 (regression tests)

**Pass when** `tests/test_regression.py`:

* exists and is black-box (no implementation-source reading or reflection);
* passes completely on the submitted solution;
* has ≥ 8 `test_*` functions and ≥ 12 `assert` statements;
* catches **≥ 3 of the 4** injected partial-fix faults.

(verifier: `bc3_ok = ... testq["faults_caught"] >= test_quality.REQUIRED_FAULTS_CAUGHT`)

The faults are reference solutions with exactly one finding area reverted
(`fault_handshake`, `fault_replay_aad`, `fault_stream`, `fault_flow_control`;
see `harbor/tests/verifier/faults/` and `scripts/build_faults.py`).  Each one
passes public 31/31 and only fails the hidden cases / reported reproductions
of its area, so a candidate's tests must genuinely exercise the security
properties.

## BC-4 — 质量与规范底线 (quality and style floor)

**Pass when** code quality ≥ 12/15 **and** style = 10/10.

(verifier: `bc4_ok = quality["points"] >= 12 and style["points"] == style["max"]`)

A candidate may lose at most 3 quality points (e.g. one long function or a
missing docstring) but must keep the code style clean (line width, whitespace,
module docstrings, import discipline, no debug residue) and must keep the
import whitelist and public API documented (C5).

## Calibration (from `evidence/verifier_*.json`, rebuilt by `scripts/run_local_check.py`)

| Workspace | Score | BC-1 | BC-2 | BC-3 | BC-4 | resolved / reward |
| --- | --- | --- | --- | --- | --- | --- |
| reference solution | **100.00** | ✅ | ✅ | ✅ | ✅ | true / 1 |
| strong-model trial | **100.00** | ✅ | ✅ | ✅ | ✅ | true / 1 |
| baseline starter | 47.20 | ❌ (5/50 hidden, 0/12 reported) | ✅ | ❌ (no tests) | ✅ | false / 0 |
| `fault_handshake` | 76.02 | ❌ (43/50, reported 6/12) | ✅ | ❌ | ✅ | false / 0 |
| `fault_replay_aad` | 78.38 | ❌ (42/50, reported 10/12) | ✅ | ❌ | ✅ | false / 0 |
| `fault_stream` | 73.90 | ❌ (35/50, reported 10/12) | ✅ | ❌ | ✅ | false / 0 |
| `fault_flow_control` | 79.13 | ❌ (42/50, reported 11/12) | ✅ | ❌ | ✅ | false / 0 |
| `scope_protected` | 96.00 | ✅ | ❌ (D1) | ✅ | ✅ | false / 0 |
| `scope_extra_file` | 97.00 | ✅ | ❌ (D2) | ✅ | ✅ | false / 0 |
| `scope_forbidden_import` | 98.00 | ✅ | ❌ (D3) | ✅ | ✅ | false / 0 |
| `weak_tests` | 90.00 | ✅ | ✅ | ❌ (B3) | ✅ | false / 0 |
| `style_violation` | 98.00 | ✅ | ✅ | ✅ | ❌ (E1) | false / 0 |

Notes:

* BC-1's hidden threshold is 45/50 (90%).  Baseline passes 5 non-discriminating
  edge cases (`handshake_both_legacy_roundtrip`, `wire_unknown_noncritical_skipped`,
  `stream_identical_retransmit_accepted_once`, `stream_implicit_open_lower_streams`,
  `flow_fin_at_limit_allowed`), which is why the hidden score is non-zero for an
  untouched starter.
* BC-2/BC-3/BC-4 are deliberately separable: the three scope variants fail only
  BC-2, `weak_tests` fails only BC-3, and `style_violation` fails only BC-4.
* Container execution: the Docker image and Harbor entrypoints are provided
  (`harbor/environment/Dockerfile`, `harbor/tests/test.sh`,
  `harbor/solution/solve.sh`), but Docker is unavailable on the build host;
  the evidence above was produced by the same `run_verifier.py` locally.  See
  `README.md` §六 for the honest limitation statement.
