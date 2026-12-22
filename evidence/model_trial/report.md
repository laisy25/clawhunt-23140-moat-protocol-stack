# Model trial report — main

- Model: `deepseek-v4.1-flash-agent` (DeepSeek V4.1 Flash Agent), isolated starter workspace, tool-calling loop
- Steps: 62 / max 72; elapsed 731 s; finish_reason: `stop`
- Verifier: **100.00/100**, resolved=true, reward=1
- Correctness 50.0/50: hidden 50/50, public 31/31, reported 12/12
- Test quality 15/15: tests=19 test functions / 138 asserts (need >= 8 / >= 12); faults caught 4/4; blackbox=True
- Code quality 15/15; scope 10/10; style 10/10

## Blocking criteria

- PASS **BC-1_correctness**: public 31/31 (failed=0, errors=0), reported 12/12 (failed=0, errors=0), hidden 50/50 (need >= 45)
- PASS **BC-2_scope**: scope 10/10
- PASS **BC-3_regression_tests**: exists=True blackbox=True passed_on_submission=True tests=19 asserts=138 faults_caught=4/4 (need >= 3)
- PASS **BC-4_quality_floor**: code quality 15/15 (need >= 12); style 10/10 (need 10)

## Hidden groups

- handshake: 11/11
- replay: 6/6
- protect: 8/8
- wire: 7/7
- stream: 10/10
- flow: 8/8

## Submission changes

- modified: moat/connection.py, moat/crypto.py, moat/errors.py, moat/handshake.py, moat/session.py, moat/streams.py, moat/wire.py
- added: tests/test_regression.py
- deleted: (none)

## Honesty / limitations

- The trial model is the DeepSeek V4.1 Flash Agent available through the harness gateway; no other frontier model was run.
- No manual changes were made to the model workspace before scoring; artifacts (`transcript.jsonl`, `trial.diff`, `submission/files/`, `verifier_result.json`) are raw.
- Docker was not available on this host; the trial ran directly on the host Python, with the same verifier the Harbor entrypoint invokes.

