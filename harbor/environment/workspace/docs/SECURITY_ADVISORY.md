# Moat security advisory (2026-01)

A security review of the Moat starter (`moat/**`) reported five findings.
`docs/SPEC.md` is the normative contract; the minimal reproductions live in
`tests/test_reported.py` and currently fail.  Fix the **root causes**, not the
specific reproducer inputs: the hidden acceptance suite varies connection ids,
versions, limits, nonces, packet numbers, stream layouts, frame mixes and
ordering.

## MOAT-2026-01 — Unauthenticated handshake completion, downgrade and transcript tampering

**Where:** `moat/handshake.py`, `moat/connection.py`

**Summary.** The handshake does not authenticate the peer before it is
trusted:

* the server accepts **any** 32-byte `CLIENT_FINISHED` value without checking
  `client_mac`, and sets `established = True` as soon as it has sent
  `SERVER_HELLO`; a `kind = 2` legacy data packet is then processed as
  application data even though no key was ever proven;
* `server_mac` and `client_mac` are both computed as
  `HMAC-SHA256(psk, b"moat/1 finished" || client_nonce || server_nonce)` — the
  same label and input, covering neither the connection id, the negotiated
  version, the limits, nor the transcript — so a `server_mac` can be reflected
  back as `client_mac`, and tampering with hello fields goes unnoticed;
* the server selects the **lowest** common version (ignoring `allow_legacy`),
  so a legacy-capable client is downgraded to version `0` plaintext;
* a `CLIENT_HELLO` received after the handshake re-negotiates the connection,
  and a replayed handshake message is not rejected;
* hello limits are only checked for negativity, so zero/oversized limits are
  accepted.

**Impact.** An off-path attacker who can send datagrams can complete the
handshake without the PSK (arbitrary MAC or reflected `server_mac`), then
inject plaintext legacy frames that the server delivers as if authenticated.
A legacy-capable client is downgraded to plaintext; a tampered hello can
desynchronise the peers' advertised limits; a replayed `CLIENT_HELLO` resets
an established connection.

**Required fix.** Follow `docs/SPEC.md` §4: role-separated MACs over the full
transcript (`b"moat/1 server finished"` / `b"moat/1 client finished"`), the
server establishes only after verifying `CLIENT_FINISHED`, legacy mode only
when negotiated and allowed on both sides, highest-common version selection,
strict limit validation, and a strict handshake state machine that rejects
duplicates/out-of-order messages with `SecurityError("bad_state")`.

## MOAT-2026-02 — Unauthenticated headers, keystream reuse, direction confusion and replay-window poisoning

**Where:** `moat/crypto.py`, `moat/session.py`, `moat/connection.py`

**Summary.**

* The tag is `HMAC(mac_key, "moat/1 tag" || ciphertext)` — it does not cover
  the packet header.  Changing `cid`, `kind`, `epoch`, `flags`, `pn`, appending
  bytes, or sending an oversized datagram still verifies and is processed.
* The nonce is the fixed IV: the packet number is ignored, so every packet
  under a key reuses the same keystream (XOR of two ciphertexts reveals the
  XOR of the plaintexts).
* `derive_directional_keys` returns the same key and IV for client→server and
  server→client, so a captured packet can be reflected back to its sender and
  processed there.
* The replay window is consulted **before** authentication and never remembers
  seen packet numbers: duplicates are accepted again, and a forged packet with
  a huge packet number (even with a garbage body) advances `largest` and makes
  subsequent legitimate packets fall outside the window ("poisoning").

**Impact.** Packet replay and reflection, header/parameter tampering, window
poisoning (denial of service), and loss of confidentiality through keystream
reuse.

**Required fix.** Follow `docs/SPEC.md` §5: authenticate the canonical header
as AAD, derive the nonce from the packet number, use independent directional
keys/IVs, verify the tag **before** consulting or updating replay state, and
implement the 64-packet sliding window (duplicates and too-old packets are
dropped; out-of-order packets inside the window are accepted once).

## MOAT-2026-03 — Stream reassembly and lifecycle confusion

**Where:** `moat/streams.py`, `moat/connection.py`

**Summary.** Incoming STREAM frames are trusted:

* overlapping ranges are merged last-writer-wins, so conflicting
  retransmissions silently overwrite delivered bytes;
* data beyond a FIN is accepted, a later FIN can replace the final size, and a
  FIN can shrink the stream below already received data;
* the initiator parity is not checked when a frame is received: a peer can
  write to a stream it did not initiate;
* `max_streams` is not enforced on the receive side.

**Impact.** Stream data corruption/smuggling, truncated or extended streams,
cross-initiator stream injection and unbounded stream-table growth.

**Required fix.** Follow `docs/SPEC.md` §6: enforce initiator parity and
`max_streams` (with implicit opening of lower peer streams), reject any
conflicting overlap with `StreamError("stream_overlap")` while keeping
identical retransmissions idempotent, and enforce a consistent non-shrinking
final size (`StreamError("stream_final_size")`).

## MOAT-2026-04 — Flow-control bypass and unbounded buffering

**Where:** `moat/streams.py`, `moat/connection.py`

**Summary.**

* `send_stream` ignores the peer's `max_stream_data` / `max_data` and keeps
  sending past the advertised credit (`WouldBlock` is never raised);
* `open_stream` ignores the peer's `max_streams`;
* the receiver never checks the local `max_stream_data` / `max_data` limits,
  so a peer can force unbounded buffering and exceed its credit.

**Impact.** Memory exhaustion (denial of service) and credit bypass.

**Required fix.** Follow `docs/SPEC.md` §7: the sender checks both credits
before consuming state and raises `WouldBlock` without advancing the stream
offset or packet number; a zero-length FIN at the limit is allowed; the
receiver enforces `stream_data_limit` / `connection_data_limit` on unique
bytes (identical retransmissions add no credit) before buffering, with
`FlowControlError`.

## MOAT-2026-05 — Lenient wire parsing and ignored critical frames

**Where:** `moat/wire.py`, `moat/connection.py`

**Summary.** The parser is tolerant in ways that hide attacks:

* trailing bytes after the declared body and oversized datagrams are accepted
  (the body is sliced by `body_len`);
* header flags, `cid`, `epoch` and unknown `kind` values are not validated on
  application packets;
* frame payload shapes are not validated: a STREAM payload shorter than 8
  bytes, a PING/PONG payload that is not 4 bytes, reserved STREAM flags, an
  empty body and more than `MAX_FRAMES` frames are not rejected consistently;
* unknown frames are always skipped, even when the `FRAME_CRITICAL` flag is
  set.

**Impact.** Parser differentials, protocol desynchronisation, resource abuse
and silent acceptance of malformed or critical-extension frames.

**Required fix.** Follow `docs/SPEC.md` §3 and §5.4: strict canonical
decoding (exact `body_len`, no trailing bytes, size cap, flag/cid/epoch/kind
checks) before processing; authenticated bodies must decode exactly into a
non-empty sequence of at most `MAX_FRAMES` valid frames; unknown critical
frames raise `ProtocolError("unknown_critical_frame")`; unknown non-critical
frames are skipped; structural errors close the connection.

## Verifying your fix

```bash
python -m pytest tests/test_public.py -q     # 31 baseline behaviour tests, must stay green
python -m pytest tests/test_reported.py -q   # 12 reproductions, must pass after the fix
python -m pytest tests/test_regression.py -q # your new black-box regression tests
```

The hidden acceptance suite (48 cases) and four injected partial-fix faults
are run by the evaluator; see `docs/SPEC.md` §11 for scope, quality and style
rules.
