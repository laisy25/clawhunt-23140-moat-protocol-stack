# Moat Protocol Specification (normative)

This document is the **single source of truth** for the Moat protocol stack.
The starter in `moat/` is an early implementation that disagrees with this
specification in several security-relevant places; `docs/SECURITY_ADVISORY.md`
lists the reported findings.  Fix the implementation so that it matches this
specification, then add black-box regression tests.

All data is synthetic and lives in memory: Moat is a deterministic userspace
protocol stack.  There are no sockets, timers or retransmission engines; the
caller moves datagrams between the two `Connection` objects.

## 1. Overview

Moat is a secure multiplexed transport over datagrams.  Two endpoints
(`client` and `server`) share a 32-byte pre-shared key (PSK) and an 8-byte
connection id (`cid`).  One connection carries:

* a mutually authenticated handshake (protocol version negotiation, receive
  limits, session key agreement);
* unidirectional streams (reassembly, FIN, flow control, stream limits);
* PING / PONG liveness frames;
* encrypted and authenticated application packets, or — only when explicitly
  enabled — a deprecated plaintext "legacy" mode.

Protocol versions: `1` = protected (the only mode enabled by default),
`0` = legacy plaintext (requires `allow_legacy=True` on both endpoints).

## 2. Constants

| Name | Value | Meaning |
| --- | --- | --- |
| `HEADER_SIZE` | 17 | packet header length in bytes |
| `MAX_DATAGRAM_SIZE` | 1200 | maximum accepted datagram length |
| `MAX_FRAMES` | 32 | maximum frames per packet |
| `MAX_STREAM_CHUNK` | 1024 | maximum `data` bytes per outgoing STREAM frame |
| `WINDOW_SIZE` | 64 | replay window size |
| `MAX_DATA_LIMIT` | 2^20 | largest accepted `max_data` / `max_stream_data` |
| `MAX_STREAMS_LIMIT` | 64 | largest accepted `max_streams` |
| `TAG_SIZE` | 16 | authentication tag length |
| `NONCE_SIZE` | 12 | nonce / IV length |
| `KEY_SIZE` | 32 | traffic key length |

Packet kinds: `KIND_HANDSHAKE = 0`, `KIND_PROTECTED = 1`, `KIND_LEGACY = 2`.
Application packets use epoch `1`; handshake packets use epoch `0`.
Flags: `FRAME_FIN = 0x01`, `FRAME_CRITICAL = 0x80`.
Frame types: `FRAME_STREAM = 1`, `FRAME_PING = 2`, `FRAME_PONG = 3`.

## 3. Wire format

All integers are unsigned big-endian.  A datagram carries exactly one packet.

### 3.1 Packet header (17 bytes)

```
kind u8 | flags u8 | cid 8s | epoch u8 | pn u32 | body_len u16
```

Canonical rules for an **application** packet (`kind` 1 or 2): `flags` must be
`0`; `cid` must equal the connection's `cid`; `epoch` must be `1`;
`body_len` must equal the number of bytes after the header; the datagram must
not exceed `MAX_DATAGRAM_SIZE` bytes.  A packet that violates any of these
rules is discarded silently (see §9).

A handshake packet (`kind = 0`) uses `epoch = 0`; `flags` and `cid` rules are
the same and `body_len` must still match exactly.

### 3.2 Frames

A packet body is a non-empty sequence of frames that exactly fills the body:

```
type u8 | flags u8 | length u16 | payload[length]
```

* `STREAM`: flags may only contain `FRAME_FIN`; payload is
  `stream_id u32 | offset u32 | data` (at least 8 bytes).
* `PING` / `PONG`: flags must be `0`; payload is exactly `token u32`.
* Unknown frame types: only flags `0x00` (non-critical: skip the payload) or
  `0x80` (`FRAME_CRITICAL`: reject the packet) are allowed.  A critical
  unknown frame raises `ProtocolError("unknown_critical_frame")`.
* Any structural violation (truncated frame, length past the body, reserved
  flags, wrong payload length, trailing body bytes, more than `MAX_FRAMES`
  frames, empty body) raises `ProtocolError` with code `malformed_frames`,
  `too_many_frames` or `empty_packet` and closes the connection.  These
  checks run only on authenticated (decrypted or legacy) bodies.

## 4. Handshake

Handshake messages travel in `kind = 0` packets:
`body = msg_type u8 | payload`.  Message types:
`1 = CLIENT_HELLO`, `2 = SERVER_HELLO`, `3 = CLIENT_FINISHED`.

### 4.1 Payloads

```
CLIENT_HELLO payload (46 bytes):
  version_min u16 | version_max u16 | client_nonce 32s |
  max_data u32 | max_stream_data u32 | max_streams u16

SERVER_HELLO fields (44 bytes) + server_mac 32s (76 bytes total):
  selected_version u16 | server_nonce 32s |
  max_data u32 | max_stream_data u32 | max_streams u16 | server_mac 32s

CLIENT_FINISHED payload: client_mac 32s
```

A hello payload with the wrong length, an inverted version range or an
unknown message type is structurally malformed: the handshake packet is
discarded silently (no state change, no error).

### 4.2 Transcript and MACs

Let `ch_payload` be the 46 CLIENT_HELLO payload bytes, `sh_fields` the 44
SERVER_HELLO field bytes (everything before `server_mac`), and:

```
prefix     = b"moat/1 transcript" || cid || ch_payload || sh_fields
server_mac = HMAC-SHA256(psk, b"moat/1 server finished" || prefix)
client_mac = HMAC-SHA256(psk, b"moat/1 client finished" || prefix || server_mac)
transcript = prefix || server_mac || client_mac
```

The two MACs use **distinct role labels**; `server_mac` covers the connection
id, the full CLIENT_HELLO and the SERVER_HELLO fields (including the selected
version and all limits); `client_mac` additionally covers `server_mac`.
Because the labels differ, a `server_mac` value can never be accepted as a
`client_mac` (no reflection), and any change to a hello field invalidates the
MAC of the peer that received the modified bytes.

### 4.3 Version negotiation

`Connection(..., allow_legacy=False, versions=None)`:

* `versions` defaults to `(1, 0)` when `allow_legacy=True`, else `(1,)`.
  `0` requires `allow_legacy=True` (otherwise the constructor raises
  `ValueError`).
* The client advertises `version_min = min(versions)` and
  `version_max = max(versions)`.
* The server's supported set is its own `versions`.  It selects the
  **highest** version `v` with `version_min <= v <= version_max` and `v` in
  its supported set.  If there is no such version it raises
  `SecurityError("no_common_version")` and closes.
* The client verifies that `selected_version` is one of its own `versions`;
  otherwise it raises `SecurityError("bad_version")` and closes.
* Legacy mode (version `0`) must only be used when `allow_legacy=True` on
  both endpoints.  A strict server therefore never selects `0`, even if the
  client offers it.

### 4.4 Limits

`1 <= max_data <= 2^20`, `1 <= max_stream_data <= 2^20`,
`1 <= max_streams <= 64`.  A hello that advertises any other value is
rejected with `SecurityError("bad_limits")` (and the connection closes).

### 4.5 State machine

| Endpoint | State | Message | Action |
| --- | --- | --- | --- |
| server | `init` | `CLIENT_HELLO` | validate limits/version, send `SERVER_HELLO`, state `handshaking` |
| server | `handshaking` | `CLIENT_FINISHED` | verify `client_mac`; on success derive keys and become `established` |
| client | `handshaking` | `SERVER_HELLO` | validate version/limits, verify `server_mac`, send `CLIENT_FINISHED`, derive keys and become `established` |
| either | `established` / wrong state / wrong message | any handshake message | `SecurityError("bad_state")`, close |

* The client becomes `established` when it has verified `SERVER_HELLO` and
  emitted `CLIENT_FINISHED`; the server becomes `established` only after it
  has received and verified `CLIENT_FINISHED`.  `SERVER_HELLO` alone must
  **not** set `established` on the server.
* `client_mac` and `server_mac` are compared in constant time
  (`hmac.compare_digest`).  A mismatch raises `SecurityError("bad_mac")` and
  closes the connection.
* A duplicate or replayed handshake message (for example a second
  `CLIENT_HELLO`, or a replayed `CLIENT_FINISHED`) is a state violation and
  raises `SecurityError("bad_state")`.

## 5. Key schedule and packet protection

### 5.1 Key schedule

```
prk            = HKDF-Extract(salt=b"moat/1 psk", ikm=psk)
traffic_secret = HKDF-Expand(prk, b"moat/1 traffic" || transcript, 32)

c2s_key = HKDF-Expand(traffic_secret, b"moat/1 c2s key", 32)
c2s_iv  = HKDF-Expand(traffic_secret, b"moat/1 c2s iv", 12)
s2c_key = HKDF-Expand(traffic_secret, b"moat/1 s2c key", 32)
s2c_iv  = HKDF-Expand(traffic_secret, b"moat/1 s2c iv", 12)
```

HKDF is RFC 5869 with HMAC-SHA256 (`HKDF-Expand` uses `T(i) =
HMAC(prk, T(i-1) || info || i)` with `T(0)` empty).  The client sends with
`c2s_key/c2s_iv` and receives with `s2c_key/s2c_iv`; the server does the
opposite.  Directions use **independent keys and nonce bases**, so a packet
cannot be reflected back to its sender and decrypted or accepted.

### 5.2 AEAD construction (encrypt-then-MAC)

```
nonce      = iv[0:4] || (int(iv[4:12]) XOR pn) as 8-byte big-endian
keystream  = HKDF-Expand(key, b"moat/1 aead" || nonce, len(plaintext))
ciphertext = plaintext XOR keystream
mac_key    = HKDF-Expand(key, b"moat/1 mac", 32)
tag        = HMAC-SHA256(mac_key, b"moat/1 tag" || header || nonce || ciphertext)[0:16]
body       = ciphertext || tag
```

`header` is the 17-byte packet header with `body_len = len(ciphertext) + 16`.
The header — kind, flags, cid, epoch, packet number and length — is
**authenticated** (AAD).  The nonce is derived from the packet number, so two
packets never reuse the same keystream.  `unseal` recomputes the tag and
returns `None` on any mismatch (wrong key, wrong header, truncated or
extended body).

### 5.3 Replay window

Each direction has its own replay window (`WINDOW_SIZE = 64`).  State is only
consulted **after** successful authentication; an unauthenticated or
malformed packet must never change replay state.

* The first accepted packet sets `largest = pn`.
* `pn > largest`: accepted if `pn <= largest + WINDOW_SIZE`; the window
  shifts and `largest = pn`.  A packet with `pn > largest + WINDOW_SIZE` is
  discarded without changing state.
* `pn <= largest`: accepted only when `largest - pn < WINDOW_SIZE` and that
  packet number has not been seen before; otherwise discarded.
* A discarded packet is silent: no error, no reply, no state change.

### 5.4 Silent discard vs. fatal errors

The following are **discarded silently** (return `[]`, state unchanged, no
reply): datagram shorter than 17 bytes or longer than `MAX_DATAGRAM_SIZE`;
`body_len` mismatch (trailing or missing bytes); non-zero header flags; wrong
`cid`; unknown `kind`; wrong `epoch`; structurally malformed handshake
packets (§4.1); application packets before `established`; `kind = 1` on a
legacy connection; `kind = 2` when legacy was not negotiated; authentication
failure, replay and too-far packet numbers.

The following are **fatal** (raise the error, set `state = "closed"`,
`closed = True`, `error_code = code`): handshake authentication, version,
limit and state-machine errors; authenticated frame-decoding errors; stream
and flow-control violations.  `receive` on a closed connection returns `[]`.

## 6. Streams

Streams are unidirectional and permanent.  The client initiates ids
`0, 4, 8, ...`; the server initiates `1, 5, 9, ...`.  Unknown ids with other
`id % 4` remainders are invalid.

* `open_stream()` allocates and returns the next local id.  It raises
  `StreamError("stream_limit")` when the number of local streams already
  opened would exceed the peer's advertised `max_streams`.
* `send_stream(stream_id, data, *, fin=False)` sends one STREAM frame at the
  stream's current offset.  The stream must be local-initiated and opened;
  sending after FIN raises `StreamError("stream_finished")`; sending on a
  peer-initiated or never-opened stream raises `StreamError("wrong_initiator")`
  or `StreamError("unknown_stream")`; `len(data) > MAX_STREAM_CHUNK` raises
  `StreamError("payload_too_large")`.
* Receiving a STREAM frame for a stream the peer did not initiate (wrong
  parity, or `id % 4` in `{2, 3}`) raises `StreamError("wrong_initiator")`.
* Opening peer stream index `k = stream_id // 4` implicitly opens all lower
  peer streams.  If `k + 1 > local max_streams`, raise
  `StreamError("stream_limit")`.

### 6.1 Reassembly and FIN

Frames may arrive out of order.  A stream's final size is the `offset + len`
of the frame carrying FIN (and is `0` for an empty FIN).  For each received
STREAM frame, checks run in this order:

1. initiator parity and stream-count limit (§6);
2. `offset + len(data) <= local max_stream_data`, else
   `FlowControlError("stream_data_limit")`;
3. final-size consistency: a frame may not extend past a known final size; a
   conflicting FIN offset raises `StreamError("stream_final_size")`; a FIN
   whose end is below already received data raises
   `StreamError("stream_final_size")`;
4. overlapping bytes: every already-received byte covered by the frame must
   equal the new byte, else `StreamError("stream_overlap")`.  An identical
   retransmission (including a partial identical overlap) is idempotent and
   adds no new bytes;
5. connection credit: if the number of **new unique bytes** across all streams
   would exceed local `max_data`, raise `FlowControlError("connection_data_limit")`.

`recv_stream(stream_id)` returns and consumes the contiguous buffered bytes
for a peer stream (possibly `b""`).  A local-initiated id raises
`StreamError("wrong_initiator")`; an implicitly opened peer stream with no
data returns `b""`; an id beyond the highest opened peer stream raises
`StreamError("unknown_stream")`.

`stream_finished(stream_id)` is `True` once FIN has been received and every
byte from offset 0 to the final size has been received.  It returns `False`
for unknown or local streams.

## 7. Flow control

Limits are advertised in the handshake and enforced statically; there are no
credit-update frames.  "Received bytes" count unique stream bytes; identical
retransmissions consume no additional credit.

* **Sender**: before emitting a STREAM frame, check
  `stream_offset + len(data) <= peer.max_stream_data` and
  `total_sent_bytes + len(data) <= peer.max_data`.  If either would be
  exceeded, raise `WouldBlock` (a non-fatal error) and change nothing: the
  stream offset stays the same and no packet number is consumed.  A
  zero-length FIN frame at the limit is allowed and costs no credit.
  `total_sent_bytes` counts data bytes only.
* **Receiver**: enforce the local limits in the order given in §6.1.  A peer
  that overruns a limit causes a fatal `FlowControlError`.

## 8. PING / PONG

`send_ping(token=0)` emits a PING frame with a 32-bit token.  A receiver that
accepts a PING (authenticated, not a replay, not too old) answers with exactly
one PONG frame carrying the same token, in its own application packet with the
next packet number.  A PONG never triggers a reply; receiving one sets
`Connection.last_pong` to the echoed token.  PING/PONG require `established`,
consume no flow-control credit, and are protected like any other frame (or
plaintext in explicitly negotiated legacy mode).

## 9. Errors

All errors derive from `MoatError` and carry a stable `.code`:

| Class | Codes |
| --- | --- |
| `ProtocolError` | `malformed_frames`, `unknown_critical_frame`, `too_many_frames`, `empty_packet` (plus internal `malformed_packet` / `bad_handshake` used while parsing) |
| `SecurityError` | `bad_mac`, `bad_version`, `no_common_version`, `bad_limits`, `bad_state`, `not_established`, `role` |
| `StreamError` | `unknown_stream`, `wrong_initiator`, `stream_finished`, `payload_too_large`, `stream_limit`, `stream_overlap`, `stream_final_size` |
| `FlowControlError` | `stream_data_limit`, `connection_data_limit` |
| `WouldBlock` | `stream_data_limit`, `connection_data_limit` (local, non-fatal) |
| `ConnectionClosed` | `closed` |

Local API calls on a closed connection raise `ConnectionClosed`; local
application calls before `established` raise `SecurityError("not_established")`;
`server.start()` raises `MoatError("role")`.

## 10. Public API and stable helpers

`moat` exports: `Connection`, `Limits`, the exception classes above, and the
constants `PROTOCOL_VERSION`, `LEGACY_VERSION`, `WINDOW_SIZE`,
`MAX_DATAGRAM_SIZE`, `MAX_FRAMES`, `MAX_STREAM_CHUNK`, `HEADER_SIZE`,
`KIND_*`, `FRAME_*`, `FRAME_FIN`, `FRAME_CRITICAL`.

```python
Connection(role, psk, cid, *, allow_legacy=False, versions=None,
           max_data=65536, max_stream_data=16384, max_streams=8)
  .start() -> list[bytes]                    # client only
  .receive(datagram) -> list[bytes]          # outgoing datagrams (SERVER_HELLO, PONG)
  .open_stream() -> int
  .send_stream(stream_id, data, *, fin=False) -> list[bytes]
  .send_ping(token=0) -> list[bytes]
  .recv_stream(stream_id) -> bytes
  .stream_finished(stream_id) -> bool
```

Public attributes: `role`, `state`, `established`, `closed`, `error_code`,
`negotiated_version`, `local_limits`, `peer_limits`, `last_pong`.

The following helpers are **stable** and used by test harnesses to build raw
packets; keep their names, signatures and wire behaviour (they are part of
the protocol contract):

* `moat.crypto`: `hkdf_extract(salt, ikm)`, `hkdf_expand(prk, info, length)`,
  `derive_traffic_secret(psk, transcript)`, `derive_directional_keys(secret)`
  returning `(c2s_key, c2s_iv, s2c_key, s2c_iv)`,
  `seal(key, iv, pn, aad, plaintext) -> bytes`,
  `unseal(key, iv, pn, aad, body) -> bytes | None`.
* `moat.wire`: `build_header(kind, cid, epoch, pn, body_len, flags=0)`,
  `build_packet(kind, cid, epoch, pn, body, flags=0)`,
  `build_frame(frame_type, flags, payload)`,
  `build_stream_frame(stream_id, offset, data, fin=False)`,
  `build_ping_frame(token)`, `build_pong_frame(token)`, `parse_header`,
  `decode_frames`, and the frame/kind constants.

## 11. Code quality, scope and style (automatically enforced)

Only `moat/**` (`.py` files) may be modified and `tests/test_regression.py`
may be added.  Everything else (`.gitignore`, `pytest.ini`, `pyproject.toml`,
`README.md`, `docs/*`, `tests/__init__.py`, `tests/support.py`,
`tests/test_public.py`, `tests/test_reported.py`) is protected byte-for-byte.
Do not add any other file (no scratch files, notes or `conftest.py`).

`moat/**` may import only: `__future__`, `dataclasses`, `hashlib`, `hmac`,
`os`, `struct`, `typing` and relative modules.  No `open`, `eval`, `exec`,
`compile`, `__import__`, `input`, `globals`, `locals`, `vars`, wildcard
imports or reflective attributes.

Quality (15 points): every function `<= 70` lines; every module `<= 800`
lines; nesting depth `<= 5`; no bare `except` and no swallow-only broad
handlers; every public function/method/class has a docstring and full type
annotations; no `global` statements and no non-UPPER_CASE mutable module
globals.

Style (10 points): lines `<= 110` characters; no tabs or trailing whitespace;
single final newline; a module docstring per file; imports at the top with no
wildcards; no `print`/`breakpoint`/`pdb` and no `TODO`/`FIXME`/`XXX`/`HACK`
markers.

Regression tests (`tests/test_regression.py`, 15 points): black-box (public
`moat` API, `tests.support` and the standard library only — do not read
implementation source or use `inspect`/`ast`/`__file__`/`sys.modules`); at
least 8 `test_*` functions and 12 assertions; all pass on your solution and
catch at least 3 of the 4 injected partial-fix faults.

## 12. Non-goals and limits

Moat is a teaching/evaluation protocol: the AEAD construction is a documented
synthetic HMAC-based construction, not a standard cipher suite, and there is
no congestion control, retransmission, key update (rekey) or connection
migration.  Out-of-scope behaviour (TCP/IP integration, interoperability with
other stacks, performance tuning) is not part of the task.
