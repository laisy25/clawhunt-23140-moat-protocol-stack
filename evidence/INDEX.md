# Evidence index — ClawHunt #23140 (Moat)

All files below are produced by the delivered verifier on workspaces that are
either committed (`harbor/solution/`, `evidence/model_trial/submission/`) or
rebuilt deterministically by `scripts/run_local_check.py`.  No result is
hand-written.  Rebuild everything with:

```bash
python scripts/run_local_check.py      # reference, baseline, 4 faults, 5 variants, tests, mutants, summary
python scripts/rescore_trial.py        # replay the strong-model submission (writes rescore.txt)
python identify.py --check             # dedup check against sibling deliveries
python scripts/make_sha256sums.py      # SHA256SUMS + evidence/MANIFEST.sha256
```

## Verifier results (JSON + stdout text)

| File | Workspace | Score | resolved / reward | Notes |
| --- | --- | --- | --- | --- |
| `verifier_reference.json` / `.txt` | starter + `harbor/solution` | **100.00** | true / 1 | hidden 50/50, public 31/31, reported 12/12, B=15, C=15, D=10, E=10 |
| `verifier_baseline.json` / `.txt` | unmodified starter | 47.20 | false / 0 | hidden 5/50, public 31/31, reported 0/12, B=0; BC-1/BC-3 fail |
| `verifier_fault_fault_handshake.json` / `.txt` | reference minus handshake fixes | 76.02 | false / 0 | hidden 43/50, reported 6/12; BC-1/BC-3 fail |
| `verifier_fault_fault_replay_aad.json` / `.txt` | reference minus protection/replay fixes | 78.38 | false / 0 | hidden 42/50, reported 10/12; BC-1/BC-3 fail |
| `verifier_fault_fault_stream.json` / `.txt` | reference minus reassembly/lifecycle fixes | 73.90 | false / 0 | hidden 35/50, reported 10/12; BC-1/BC-3 fail |
| `verifier_fault_fault_flow_control.json` / `.txt` | reference minus flow-control accounting | 79.13 | false / 0 | hidden 42/50, reported 11/12; BC-1/BC-3 fail |
| `verifier_scope_protected.json` / `.txt` | protected file modified | 96.00 | false / 0 | only BC-2 fails (D=6) |
| `verifier_scope_extra_file.json` / `.txt` | extra scratch file left | 97.00 | false / 0 | only BC-2 fails (D=7) |
| `verifier_scope_forbidden_import.json` / `.txt` | `import subprocess` in `moat/` | 98.00 | false / 0 | only BC-2 fails (D=8) |
| `verifier_weak_tests.json` / `.txt` | placeholder regression tests | 90.00 | false / 0 | only BC-3 fails (B=5) |
| `verifier_style_violation.json` / `.txt` | 120-char line in `moat/wire.py` | 98.00 | false / 0 | only BC-4 fails (E=8) |

`reward_reference/reward.txt` = `1`, `reward_baseline/reward.txt` = `0`
(with `rubric.json` copies) — the Harbor reward artifacts.

## Tests, hidden inventory and faults

| File | Content |
| --- | --- |
| `tests.txt` | reference: `31+12+21 = 64 passed`, per-file runs (`31 passed`, `12 passed`, `21 passed`), `hidden: 50/50 passed` (UTF-8, green only) |
| `tests_baseline.txt` | starter: `31 passed` public, `12 failed` reported |
| `hidden_reference.jsonl` | 50 hidden cases on the reference, every row `ok: true` with timing |
| `hidden_inventory.txt` | 50 case names by group (11/6/8/7/10/8), 4 faults, 10 protected hashes |
| `mutants.txt` / `mutants.json` | reference regression tests vs each fault: public 31/31, caught 4/4, failed test names |
| `summary.json` | machine-readable roll-up: reference/baseline/faults/variants/regression_faults_caught |

## Model trial (`model_trial/`)

| File | Content |
| --- | --- |
| `prompt.md` | task prompt + protocol parameters actually used |
| `transcript.jsonl` | 62-step raw transcript (assistant content, tool calls, outputs, token usage) |
| `meta.json` | model id, limits, steps, elapsed, usage, finish reason, final report |
| `submission/files/**` | the model's final changed files (7 `moat/*.py` + `tests/test_regression.py`) |
| `trial.diff` | unified diff vs starter (1,141 lines) |
| `changed_files.json` | modified / added / deleted lists |
| `verifier_result.json` | full verifier result: **100.00**, resolved=true, reward=1 |
| `verifier_summary.txt` | raw verifier stdout |
| `reward/reward.txt` / `reward/rubric.json` | reward artifact (`1`) |
| `rescore.txt` | independent re-score of the recorded submission (`matches recorded: True`) |
| `report.md` | generated trial report |
| `provenance.txt` | protocol, timestamps, submission SHA-256 hashes, honesty notes |
| `README.md` | artifact guide |

## Originality / integrity

| File | Content |
| --- | --- |
| `identify.txt` | content fingerprints (whole package, starter, verifier, reference, governance, instruction SHA-256) |
| `identify_check.txt` | per-file hash comparison against sibling deliveries → **no substantive overlap** |
| `MANIFEST.sha256` | SHA-256 of every evidence file |
| `../SHA256SUMS` | SHA-256 of every delivered file (except itself and `MANIFEST.sha256`) |

## Honest limitations

* Docker is unavailable on the build host → the Harbor image / `test.sh` were
  not executed in a container; all results come from the same
  `harbor/tests/verifier/run_verifier.py` on Windows 11 x64 / Python 3.14.0 /
  pytest 9.2.0.
* Only one strong-model trial was run (`deepseek-v4.1-flash-agent`); no other
  model was available through the gateway, so none is reported.
