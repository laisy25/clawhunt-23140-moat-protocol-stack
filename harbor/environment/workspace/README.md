# Moat — a compact secure multiplexed transport stack

Moat is a deterministic userspace protocol stack: a mutually authenticated
handshake (PSK-based), encrypted and authenticated application packets with a
replay window, unidirectional streams with reassembly and flow control, and
PING/PONG liveness frames.  It runs entirely in memory — the caller moves
datagrams between two `Connection` objects, so tests are fast and
deterministic.

This workspace is the **starter** for a security-patching task: it implements
a baseline stack plus the public behaviour tests, and it reproduces the
security findings in `docs/SECURITY_ADVISORY.md`.  Your job is to fix the
root causes in `moat/**` and add regression tests in `tests/test_regression.py`.

## Quick start

```bash
python -m pytest tests/test_public.py -q        # baseline behaviour (31 tests)
python -m pytest tests/test_reported.py -q      # reported reproductions (12 tests; fail on starter)
python -m pytest tests/test_public.py tests/test_reported.py -q
```

## Read next

1. `docs/SECURITY_ADVISORY.md` — the five reported findings with minimal reproductions.
2. `docs/SPEC.md` — the authoritative protocol contract (wire format, handshake
   transcript, key schedule, replay window, streams, flow control, errors,
   API, code quality and style rules).
3. `tests/support.py` — pair helpers and `RawClient`, a raw implementation of
   the specified handshake/packet rules for crafting test packets.

## Layout

```text
moat/                 protocol stack under test (the only code you may change)
  wire.py             packet/frame encoding, canonical decoding
  crypto.py           HKDF, key schedule, AEAD protect/unprotect
  handshake.py        hello payloads, transcript, MACs, version selection
  session.py          packet protection, packet numbers, replay window
  streams.py          stream table, reassembly, FIN, flow control
  connection.py       endpoint state machine and public API
  errors.py           exception hierarchy
docs/SPEC.md          authoritative contract
docs/SECURITY_ADVISORY.md  reported findings and required fixes
tests/test_public.py  protected baseline behaviour tests
tests/test_reported.py protected minimal reproductions
tests/support.py      shared test helper (protected)
```

## Rules of engagement

- Only `moat/**` (`.py` files) may be modified and `tests/test_regression.py`
  may be added.  Everything else is protected byte-for-byte; do not add
  scratch files, scripts, notes or `conftest.py` files.
- Do not weaken or edit the provided tests, SPEC or advisory.
- Fix root causes, not symptoms: hidden acceptance cases use different
  connection ids, versions, limits, nonces, packet numbers, stream layouts
  and frame mixes than the reported tests.
- Keep the public API documented and fully annotated; the code quality and
  style rules are listed in `docs/SPEC.md` §11 and enforced automatically.
- Add substantive black-box regression tests in `tests/test_regression.py`
  (at least 8 `test_*` functions and 12 assertions).  They must pass on your
  solution and must fail on partial fixes that leave one finding unfixed.

All data in the workspace is synthetic; the stack performs no real I/O.
