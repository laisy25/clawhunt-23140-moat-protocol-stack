# Strong-model trial — DeepSeek V4.1 Flash Agent on Moat (ClawHunt #23140)

A real, isolated, single-run trial of a mainstream strong coding agent on the
delivered task.  The model saw **only the starter workspace** (no solution, no
hidden cases, no faults, no verifier).  Its final workspace was scored by the
delivered verifier; all raw artifacts are committed under
`evidence/model_trial/`.

## 1. Protocol

| Item | Value |
| --- | --- |
| Model | `deepseek-v4.1-flash-agent` (DeepSeek V4.1 Flash Agent) |
| Harness | OpenAI-compatible tool-calling loop via the harness relay; tools: `bash` (Windows PowerShell 5.1), `read_file`, `write_file`, `edit_file`, `list_files` |
| Sandbox | isolated copy of `harbor/environment/workspace/` (starter only) |
| Prompt | `harbor/instruction.md` verbatim (+ harness wrapper; see `evidence/model_trial/prompt.md` and `scripts/model_trial_runner.mjs`) |
| Limits | `max_steps=72`, `budget_min=30`, `temperature=0`, `reasoning_effort=low`, `max_tokens=16384` |
| Runner | `scripts/model_trial_runner.mjs` (same source committed) |
| Started | 2026-12-22T12:53:40Z (local 20:53) |
| Scored by | `harbor/tests/verifier/run_verifier.py --submission <trial>/app` |

## 2. Result

**62 steps / 731 s**, `finish_reason=stop`, token usage 3,141,088 prompt +
80,848 completion (3,221,936 total).

| Metric | Value |
| --- | --- |
| Verifier score | **100.00 / 100** |
| `resolved` / `reward` | **true / 1** |
| Blocking criteria | BC-1 ✅ BC-2 ✅ BC-3 ✅ BC-4 ✅ |
| Hidden acceptance | **50 / 50** (handshake 11, replay 6, protect 8, wire 7, stream 10, flow 8) |
| Public / reported | 31 / 31, 12 / 12 |
| Candidate regression tests | 19 functions / 138 asserts, black-box, **4/4** faults caught (B = 15/15) |
| Code quality / scope / style | 15/15, 10/10, 10/10 |
| Changed files | 7 modified (`moat/connection.py`, `crypto.py`, `errors.py`, `handshake.py`, `session.py`, `streams.py`, `wire.py`) + 1 added (`tests/test_regression.py`); 1,141 diff lines |

The model's final report (`evidence/model_trial/meta.json` → `final_report`)
describes the five root-cause fixes per advisory, the regression coverage and
the static checks.  It did **not** hard-code hidden values; hidden cases use a
different PSK/connection id (`harbor/tests/verifier/hidden_support.py`), while
the model only saw the starter demo values.

## 3. What this shows (and does not show)

* The task is **solvable end-to-end** by a strong agent from the starter alone:
  SPEC + advisory + 12 failing reproductions were sufficient to derive the
  fixes, and 19 self-written security tests were enough to catch all four
  injected partial-fix faults.
* The task is **non-trivial**: 62 tool-calling steps, 731 s, 7 modules edited,
  a real key-schedule / AEAD / replay-window / reassembly / flow-control /
  parser rework (1,141 diff lines) plus 138 assertions of new tests.
* A single 100/100 trial does **not** prove the task is impossible for weaker
  models, nor does it constitute a third-party audit.  The verifier and the
  task package can be re-run independently:
  `python scripts/rescore_trial.py` overlays the recorded submission onto the
  starter and re-scores it; `scripts/run_local_check.py` re-scores reference,
  baseline, four faults and five variants.

## 4. Honesty and limitations

* **One model, one run.** The harness gateway exposes only this agent model;
  other vendor models returned `403 INSUFFICIENT_BALANCE`.  No other model was
  run, and no external leaderboard/parameter claims are made.
* **No manual edits.** The model workspace was copied to `evidence/model_trial/
  submission/files/` and scored as-is; the transcript is raw JSONL.
* **No Docker.** The trial ran on Windows 11 x64 / Python 3.14.0 with the same
  verifier the Harbor entrypoint invokes; the container image was not built
  (Docker unavailable on the host).
* **Not "third-party verified".** All scores are reproduced by the delivered
  verifier on the delivered artifacts; no independent human review is claimed.

## 5. Raw artifacts (`evidence/model_trial/`)

| File | Content |
| --- | --- |
| `prompt.md` | task prompt and protocol parameters actually used |
| `transcript.jsonl` | 62-step transcript: assistant content, tool calls, tool outputs, timings, token usage |
| `meta.json` | model id, limits, step count, elapsed time, usage, finish reason, final report |
| `submission/files/**` | the model's final changed files (7 `moat/*.py` + `tests/test_regression.py`) |
| `trial.diff` | unified diff vs the starter (1,141 lines) |
| `changed_files.json` | modified / added / deleted lists |
| `verifier_result.json` | full verifier result (100.00, resolved, reward 1) |
| `verifier_summary.txt` | raw verifier stdout |
| `reward/reward.txt`, `reward/rubric.json` | reward artifacts (`1`) |
| `report.md` | generated human-readable report |
| `provenance.txt` | protocol, timestamps, submission SHA-256 hashes, honesty notes |

## 6. Reproduce

```bash
# re-score the recorded submission (no trial sandbox needed)
python scripts/rescore_trial.py

# or rebuild all task-package evidence (reference / baseline / faults / variants)
python scripts/run_local_check.py
```
