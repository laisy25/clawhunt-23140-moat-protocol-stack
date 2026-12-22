# Sources, licenses and originality (ClawHunt #23140 — Moat)

## 1. What was delivered

A complete expert-level **Security Patching** task in the network-protocol-stack
domain: task statement, deterministic environment, reference solution,
executable 100-point rubric, four blocking criteria, 50 hidden acceptance
cases, four injected partial-fix faults, five calibration variants, a real
strong-model trial, and all evidence.  The deliverable is **one task**, not a
business system.

## 2. Source and provenance table

| Item | Source | How obtained / where |
| --- | --- | --- |
| Task statement, scope, 4 acceptance criteria | ClawHunt problem **#23140** (platform API, customer-side item `#14127`) | `GET /api/v1/problems/23140` → `TASK.md` / `harbor/instruction.md` (verbatim task text, rephrased into the task prompt) |
| Protocol design, wire format, key schedule, replay window, stream/flow rules | Original work for this task | `harbor/environment/workspace/docs/SPEC.md` |
| Five security findings and required fixes | Original work for this task | `docs/SECURITY_ADVISORY.md`; minimal reproductions in `tests/test_reported.py` |
| Starter implementation (`moat/**`, 8 modules) | Original, written for this task | `harbor/environment/workspace/moat/`; synthetic PSK/CID `tests/support.py` |
| Public tests (31) and reported reproductions (12) | Original | `tests/test_public.py`, `tests/test_reported.py`; harness in `tests/support.py` |
| Reference solution (8 modules + 21 regression tests / 98 asserts) | Original | `harbor/solution/moat/`, `harbor/solution/tests/test_regression.py` |
| Hidden acceptance cases (50, six groups) | Original; distinct PSK/CID (`harb0r42`, derived key), nonces, packet numbers, stream layouts | `harbor/tests/verifier/hidden_cases.py`, `hidden_support.py` |
| Injected faults (4) and calibration variants (5) | Original; built from the reference by `scripts/build_faults.py` / `scripts/run_local_check.py` | `harbor/tests/verifier/faults/`, `evidence/verifier_*.json` |
| Strong-model trial | Real single run of `deepseek-v4.1-flash-agent` in an isolated starter copy | `evidence/model_trial/`; protocol in `MODEL_TRIAL.md`; runner `scripts/model_trial_runner.mjs` |
| Test/verifier dependencies | Python ≥ 3.10 standard library at runtime; `pytest==9.2.0` at test time (MIT) | `pyproject.toml`, `harbor/environment/Dockerfile` |
| Container base image | `python:3.12-slim` (official Docker Hub image; not built on this host) | `harbor/environment/Dockerfile` |

No third-party source code, datasets, images, fonts, corpora, or commercial
assets are included.  All security constants (PSK, connection ids, nonces,
tokens, stream ids, limits) and all "secrets" used in tests are **synthetic
public test values** generated for this exercise; they are not credentials and
grant no access to any system.  The protocol is a teaching/evaluation design
with a documented synthetic HMAC-based AEAD construction; it is not a
production cipher suite and is not presented as one.

## 3. Originality / dedup

`identify.py` computes content fingerprints of the package and compares every
non-boilerplate file hash with sibling deliveries in the same workspace.
Result recorded in `evidence/identify_check.txt` (run `python identify.py
--check` to reproduce): **no substantive overlap**.

The protocol, module layout, API, tests, hidden cases, faults and docs were
written from scratch for this task; shared infrastructure (verifier entrypoint,
Harbor layout, license texts) is generic and/or boilerplate.

## 4. Licenses (covering AI training, evaluation and modification)

| Material | License | File |
| --- | --- | --- |
| Code (`moat/**`, `harbor/**`, `tests/**`, `scripts/**`, `identify.py`) | **MIT** | `LICENSE` |
| Task text, SPEC, advisory, rubric, blocking criteria, model-trial write-up and other docs | **CC BY 4.0** | `LICENSE-DOCS.md` |
| Synthetic test data and trial outputs | CC0 / CC BY 4.0 compatible | `LICENSE-DOCS.md` |

Both licenses explicitly permit use for AI model training, evaluation and
modification (with attribution for the CC BY 4.0 documents).  Attribution:
"laisy25 / ClawHunt #23140 Moat task package".

## 5. Compliance statement

* **No real production data**: every connection id, PSK, nonce, stream,
  message and limit is synthetic; the stack performs no file, network or
  process I/O.
* **No valid credentials**: the PSK and connection id in `tests/support.py`
  and `hidden_support.py` are public exercise constants, not secrets.
* **No personal data**: no names, e-mails, accounts or user records.
* **No third-party content without a license**: none is bundled; the only
  third-party runtime/test tooling (`pytest`, the `python:3.12-slim` base
  image) is standard open-source tooling, not shipped as task content.
* **Traceable provenance**: the task text maps to ClawHunt #23140; the trial
  maps to a recorded transcript, submission hashes and verifier JSON; hashes
  for the whole package are in `SHA256SUMS` and `evidence/MANIFEST.sha256`.
* **No fabricated results**: every score in the docs and proposal is produced
  by the delivered verifier on a workspace that is either committed
  (`harbor/solution/`, `evidence/model_trial/submission/`) or rebuilt by
  `scripts/run_local_check.py`; container execution and second-model results
  are explicitly declared as not run.

## 6. Environment and honesty notes

* **Docker not available** on the build host: `harbor/environment/Dockerfile`
  (`python:3.12-slim` + `pytest==9.2.0`), `harbor/tests/test.sh` and
  `harbor/solution/solve.sh` follow Harbor 1.4 but were **not executed inside
  a container**.  The same `harbor/tests/verifier/run_verifier.py` was used
  locally on Windows 11 x64 / Python 3.14.0 / pytest 9.2.0.
* **One strong model**: only `deepseek-v4.1-flash-agent` was available through
  the harness gateway; the trial is a real single run (62 steps, 731 s,
  100.00).  No other model was run or fabricated.
* **Synthetic AEAD**: Moat's packet protection is an HMAC-SHA256-based
  encrypt-then-MAC construction defined in `docs/SPEC.md` §5; it is not a
  standardised cipher suite and is intended for deterministic evaluation only.

## 7. Dependency versions and licenses

| Dependency | Version | License | Role |
| --- | --- | --- | --- |
| Python (runtime for `moat/**`, `scripts/**`) | ≥ 3.10 (host verification: CPython 3.14.0; container image: 3.12) | PSF License 2.0 | standard library only — no third-party runtime packages |
| `pytest` (test runner only) | 9.2.0 | MIT | runs `tests/test_*.py` and the verifier's pytest subprocesses; not imported by `moat/**` |
| `python:3.12-slim` (Docker base image) | official Docker Hub image, not built here | PSF License 2.0 + Debian package licenses (all open source) | `harbor/environment/Dockerfile` base; image was not built on this host (Docker unavailable) |
| HMAC-SHA256 / HKDF | RFC 2104 / RFC 5869 | standards (implemented with the Python standard library `hmac`/`hashlib`) | protocol PRF and AEAD construction |

No vendored third-party source code, wheels, datasets or models are included
in the delivered package; the only external artefacts are the public
open-source tools listed above, installed at image build / test time.

