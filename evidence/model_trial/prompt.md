# Strong-model trial — prompt actually sent

- Trial: `main`
- Model: `deepseek-v4.1-flash-agent` (DeepSeek V4.1 Flash Agent)
- Protocol: OpenAI-compatible tool-calling loop; tools: `bash` (PowerShell 5.1), `read_file`, `write_file`, `edit_file`, `list_files`; max_steps=72; budget_min=30; temperature=0; reasoning_effort=low
- Sandbox: isolated copy of `harbor/environment/workspace/` (starter only; no solution, hidden cases, faults or verifier).
- System/user wrapper: see `scripts/model_trial_runner.mjs` (`SYSTEM` / `USER` constants); the task prompt below is `harbor/instruction.md` verbatim.

## Task prompt (`harbor/instruction.md`)

# Task — Moat transport stack security patching

You are a security engineer for **Moat**, a compact secure multiplexed
transport stack (Python ≥ 3.10, standard library only; the workspace root is
your current directory, mounted at `/app` in the task container).  A security
review reported five findings in `docs/SECURITY_ADVISORY.md`; the minimal
reproductions are in `tests/test_reported.py` and currently fail.

## Goal

Fix the **root causes** of all five findings in `moat/**` so that the
implementation matches `docs/SPEC.md` (the authoritative contract):

1. **MOAT-2026-01 — handshake authentication, version negotiation and state**:
   the server verifies `CLIENT_FINISHED` before becoming established;
   `server_mac` and `client_mac` are role-separated HMACs over the full
   canonical transcript (connection id, both hello payloads, selected version
   and limits); legacy mode is used only when both sides allow it and only the
   highest common version is selected; limits are validated; replayed or
   out-of-order handshake messages are rejected.
2. **MOAT-2026-02 — packet protection and replay**: the canonical packet
   header is authenticated as AAD; the nonce is derived from the packet
   number; client→server and server→client use independent keys and nonce
   bases; authentication happens before replay state; a 64-packet sliding
   window accepts out-of-order packets once and drops duplicates, too-old and
   too-far packet numbers.
3. **MOAT-2026-03 — stream reassembly and lifecycle**: conflicting overlaps
   are rejected (identical retransmissions are idempotent), the final size is
   consistent and non-shrinking, initiator parity is enforced, and peer
   `max_streams` is enforced with implicit opening of lower streams.
4. **MOAT-2026-04 — flow control**: senders respect the peer's
   `max_stream_data` / `max_data` / `max_streams` (`WouldBlock`, without
   consuming state; a zero-length FIN at the limit is allowed); receivers
   reject overruns with `FlowControlError`, counting unique bytes only.
5. **MOAT-2026-05 — wire hardening**: strict canonical packet/frame parsing,
   size and frame-count caps, unknown critical frames rejected, malformed or
   empty authenticated bodies rejected, unknown non-critical frames skipped.

The authoritative contract is `docs/SPEC.md`.  Read `docs/SECURITY_ADVISORY.md`,
`docs/SPEC.md`, `moat/**`, `tests/support.py` and the two test files before
changing anything.

## Deliverables

* Patched `moat/**` (only `.py` files; keep the public API and the stable
  helper functions listed in `docs/SPEC.md` §10).
* New `tests/test_regression.py`: black-box regression tests (public `moat`
  API + `tests.support` + standard library only) covering all five findings
  and their variants; at least 8 `test_*` functions and 12 assertions; they
  must pass on your solution and must catch partial fixes that leave one
  finding unfixed.
* Everything else stays **byte-for-byte unchanged**: `tests/test_public.py`,
  `tests/test_reported.py`, `tests/support.py`, `tests/__init__.py`,
  `docs/*`, `README.md`, `pyproject.toml`, `pytest.ini`, `.gitignore`.  Do not
  add any other file.

## Acceptance (what the evaluator runs)

* `python -m pytest tests/test_public.py -q` → 31 passed.
* `python -m pytest tests/test_reported.py -q` → 12 passed.
* 48 hidden acceptance cases (fresh connection ids, versions, limits, nonces,
  packet numbers, stream layouts and frame mixes) — at least 44/48 must pass.
* `python -m pytest tests/test_regression.py -q` → all pass; ≥ 8 tests,
  ≥ 12 asserts; black-box; catches ≥ 3 of 4 injected partial-fix faults.
* Static checks: scope (protected hashes, allowed paths, import whitelist, no
  escape hatches), code quality (C1–C6) and style (E1–E5) — see
  `docs/SPEC.md` §11.

## Constraints

* Only the standard library modules in the `docs/SPEC.md` §11 whitelist plus
  relative imports; no network, file, process or reflection access from
  `moat/**`.
* Keep all public API docstrings and full type annotations.
* Do not hard-code connection ids, stream layouts, packet numbers, nonces or
  test ordering; decisions must follow from runtime state and configured
  limits.
* Do not modify the protected files or weaken tests; do not leave scratch
  files behind.
* `python -m pytest tests/test_public.py tests/test_reported.py -q` should
  show 43 passed when you are done; run `git status` to confirm only
  `moat/**` and `tests/test_regression.py` differ.

All data is synthetic; the stack performs no real network or file I/O.

