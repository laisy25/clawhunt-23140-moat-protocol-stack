# model_trial/ — strong-model trial raw artifacts (ClawHunt #23140)

This directory holds the **real, unedited** artifacts of the strong-model trial
recorded for this task package.  Summary and interpretation live in
[`MODEL_TRIAL.md`](../../MODEL_TRIAL.md).

| File / directory | Content |
| --- | --- |
| `prompt.md` | Task prompt the model received (`harbor/instruction.md`) plus trial protocol parameters |
| `transcript.jsonl` | Full 62-step transcript: assistant content/tool calls, tool outputs, timings, token usage, finish reasons |
| `meta.json` | Model id, protocol parameters, step count, elapsed time, token usage, finish reason, final report |
| `submission/files/**` | The model's final changed files (7 modified `moat/*.py` + new `tests/test_regression.py`) |
| `trial.diff` | Unified diff of the model's final workspace vs the starter (1,141 lines) |
| `changed_files.json` | Modified / added / deleted file lists |
| `verifier_result.json` | Original scoring of the final workspace by `harbor/tests/verifier/run_verifier.py` (the same entry `test.sh` invokes) |
| `verifier_summary.txt` | Raw verifier stdout for that scoring run |
| `reward/reward.txt`, `reward/rubric.json` | Reward artifacts written by the verifier (reward `1`) |
| `rescore.txt` | Independent re-score of the recorded submission via `scripts/rescore_trial.py` (`matches recorded: True`) |
| `report.md` | Human-readable trial report generated from the raw artifacts |
| `provenance.txt` | Protocol, sandbox, timestamps, submission SHA-256 hashes and honesty notes |
| `README.md` | This guide |

## Trial at a glance

- **Model**: `deepseek-v4.1-flash-agent` (DeepSeek V4.1 Flash Agent), isolated
  starter copy, OpenAI-compatible tool-calling loop (`bash`, `read_file`,
  `write_file`, `edit_file`, `list_files`), `max_steps=72`, `budget_min=30`,
  temperature 0, reasoning effort low.
- **Run**: 62 steps, 731 s, `finish_reason=stop`; 3,141,088 prompt tokens +
  80,848 completion tokens; the model produced a final report.
- **Verifier score**: **100.00 / 100**, `resolved=true`, `reward=1`
  (BC-1 ✅, BC-2 ✅, BC-3 ✅, BC-4 ✅).
  - Correctness 50.00/50: hidden **50/50**, public **31/31**, reported **12/12**.
  - Test quality 15/15: 19 test functions / 138 asserts / 4-of-4 faults caught,
    black-box, all pass on the submission.
  - Code quality 15/15, scope 10/10, style 10/10.
- **Changes**: 7 modified modules (`moat/connection.py`, `crypto.py`,
  `errors.py`, `handshake.py`, `session.py`, `streams.py`, `wire.py`) + new
  `tests/test_regression.py`; 1,141 diff lines.

## Reproduce

```bash
# re-score the recorded submission (no sandbox needed)
python scripts/rescore_trial.py

# or rebuild all task-package evidence
python scripts/run_local_check.py
```

The trial ran on Windows 11 x64 / Python 3.14.0 against the starter workspace;
no solution, hidden cases, faults or verifier were visible to the model, and
no manual edits were made to its workspace before scoring.
