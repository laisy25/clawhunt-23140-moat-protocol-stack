"""Hidden acceptance cases for the Moat security-patching task (ClawHunt #23140).

50 cases in six groups: handshake (11), replay (6), protect (8), wire (7),
stream (10) and flow (8).  The cases use their own PSK, connection id, nonces
and packet numbers and build attack datagrams from the normative rules in
``docs/SPEC.md``.  Each function raises ``AssertionError`` on failure.
"""

from __future__ import annotations

import struct
from typing import Callable

from moat import (
    Connection,
    FlowControlError,
    MoatError,
    ProtocolError,
    SecurityError,
    StreamError,
    WouldBlock,
)
from hidden_support import (
    CH_MAX_STREAMS_OFFSET,
    CID,
    FRAME_CRITICAL,
    FRAME_PING,
    FRAME_STREAM,
    PSK,
    SH_MAX_DATA_OFFSET,
    Craft,
    HiddenRaw,
    body_of,
    client_hello_payload,
    connect_pair,
    craft_for,
    frame,
    header_fields,
    parse_server_hello,
    patch,
    ping_frame,
    repack,
    stream_frame,
)


def expect_error(kind: type[BaseException], code: str, call: Callable[[], object]) -> None:
    """Assert that ``call`` raises ``kind`` (or any MoatError) with ``.code == code``."""
    try:
        call()
    except kind as exc:
        actual = getattr(exc, "code", None)
        assert actual == code, f"expected code {code!r}, got {actual!r} ({type(exc).__name__}: {exc})"
        return
    except MoatError as exc:
        raise AssertionError(f"expected {kind.__name__}({code!r}), got {type(exc).__name__}({exc.code!r})") from exc
    except Exception as exc:  # noqa: BLE001 - any other exception is a failure
        raise AssertionError(f"expected {kind.__name__}({code!r}), got {type(exc).__name__}: {exc}") from exc
    raise AssertionError(f"expected {kind.__name__}({code!r}), but nothing was raised")


# ------------------------------------------------------------------ handshake
def case_handshake_reflection_rejected() -> None:
    """A server_mac reflected as client_mac is rejected."""
    server = Connection("server", PSK, CID)
    raw = HiddenRaw()
    server_hello = server.receive(raw.hello())[0]
    parsed = parse_server_hello(server_hello)
    reflected = raw.finish(server_hello, override_mac=parsed["server_mac"])
    expect_error(SecurityError, "bad_mac", lambda: server.receive(reflected))
    assert server.established is False
    assert server.closed is True


def case_handshake_unknown_mac_rejected() -> None:
    """An attacker-chosen CLIENT_FINISHED MAC is rejected."""
    for fake in (b"\x00" * 32, bytes((index * 5 + 1) & 0xFF for index in range(32))):
        server = Connection("server", PSK, CID)
        raw = HiddenRaw()
        server_hello = server.receive(raw.hello())[0]
        forged = raw.finish(server_hello, override_mac=fake)
        expect_error(SecurityError, "bad_mac", lambda: server.receive(forged))
        assert server.established is False
        assert server.closed is True


def case_handshake_server_not_established_before_finished() -> None:
    """SERVER_HELLO alone does not establish the server; valid FINISHED does."""
    server = Connection("server", PSK, CID)
    raw = HiddenRaw()
    server_hello = server.receive(raw.hello())[0]
    assert server.established is False
    assert server.state == "handshaking"
    valid = raw.finish(server_hello)
    assert server.receive(valid) == []
    assert server.established is True
    assert server.state == "established"


def case_handshake_legacy_data_before_finished_dropped() -> None:
    """A legacy plaintext frame is not delivered before the handshake completes."""
    server = Connection("server", PSK, CID)
    raw = HiddenRaw()
    server.receive(raw.hello())
    legacy = raw.legacy(1, stream_frame(0, 0, b"pwn", fin=True))
    assert server.receive(legacy) == []
    assert server.established is False
    expect_error(MoatError, "not_established", lambda: server.recv_stream(0))


def case_handshake_disallows_legacy_selects_v1() -> None:
    """A legacy-capable client still negotiates version 1 with a strict server."""
    client, server = connect_pair(client_kwargs={"allow_legacy": True})
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"hidden-secret")[0]
    assert header_fields(datagram)["kind"] == 1
    assert b"hidden-secret" not in datagram


def case_handshake_legacy_only_client_rejected() -> None:
    """A strict server rejects a client that only offers legacy version 0."""
    server = Connection("server", PSK, CID)
    raw = HiddenRaw(version_min=0, version_max=0)
    expect_error(SecurityError, "no_common_version", lambda: server.receive(raw.hello()))
    assert server.established is False
    assert server.closed is True


def case_handshake_both_legacy_roundtrip() -> None:
    """Legacy mode works when both endpoints explicitly allow it."""
    client, server = connect_pair(
        client_kwargs={"allow_legacy": True, "versions": (0,)},
        server_kwargs={"allow_legacy": True},
    )
    assert client.negotiated_version == 0
    assert server.negotiated_version == 0
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"legacy", fin=True)[0]
    assert header_fields(datagram)["kind"] == 2
    assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"legacy"
    assert server.stream_finished(stream_id) is True


def case_handshake_tampered_server_limits_rejected() -> None:
    """Tampering with SERVER_HELLO limits invalidates server_mac."""
    client = Connection("client", PSK, CID)
    server = Connection("server", PSK, CID)
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    tampered = patch(server_hello, SH_MAX_DATA_OFFSET, struct.pack(">I", 500000))
    expect_error(SecurityError, "bad_mac", lambda: client.receive(tampered))
    assert client.established is False
    assert client.closed is True


def case_handshake_tampered_client_limits_rejected() -> None:
    """Tampering with CLIENT_HELLO limits invalidates server_mac at the client."""
    client = Connection("client", PSK, CID)
    server = Connection("server", PSK, CID)
    hello = client.start()[0]
    tampered_hello = patch(hello, CH_MAX_STREAMS_OFFSET, struct.pack(">H", 4))
    server_hello = server.receive(tampered_hello)[0]
    expect_error(SecurityError, "bad_mac", lambda: client.receive(server_hello))
    assert client.established is False


def case_handshake_duplicate_client_hello_rejected() -> None:
    """A replayed CLIENT_HELLO on an established connection is a state error."""
    client = Connection("client", PSK, CID)
    server = Connection("server", PSK, CID)
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    client_finished = client.receive(server_hello)[0]
    assert server.receive(client_finished) == []
    expect_error(SecurityError, "bad_state", lambda: server.receive(hello))
    assert server.closed is True


def case_handshake_invalid_limits_rejected() -> None:
    """Zero or oversized limits in CLIENT_HELLO are rejected."""
    for kwargs in ({"max_data": 0}, {"max_streams": 65}, {"max_stream_data": (1 << 20) + 1}):
        server = Connection("server", PSK, CID)
        raw = HiddenRaw(**kwargs)
        expect_error(SecurityError, "bad_limits", lambda: server.receive(raw.hello()))
        assert server.established is False


# --------------------------------------------------------------------- replay
def case_replay_duplicate_ping_not_answered() -> None:
    """A replayed PING is discarded and produces no second PONG."""
    client, server = connect_pair()
    ping = client.send_ping(131)[0]
    first = server.receive(ping)
    assert len(first) == 1
    assert client.receive(first[0]) == []
    assert client.last_pong == 131
    assert server.receive(ping) == []
    assert server.closed is False


def case_replay_duplicate_ping_after_traffic() -> None:
    """Duplicates are still rejected after later packet numbers arrived."""
    client, server = connect_pair()
    pings = [client.send_ping(token)[0] for token in (141, 142)]
    for datagram in pings:
        assert len(server.receive(datagram)) == 1
    assert server.receive(pings[0]) == []
    assert server.receive(pings[1]) == []


def case_replay_out_of_order_pings_each_answered_once() -> None:
    """Out-of-order packet numbers inside the window are accepted exactly once."""
    client, server = connect_pair()
    pings = [client.send_ping(token)[0] for token in (151, 152, 153)]
    for datagram in (pings[2], pings[0], pings[1]):
        assert len(server.receive(datagram)) == 1
    for datagram in pings:
        assert server.receive(datagram) == []


def case_replay_forged_future_pn_does_not_poison() -> None:
    """A forged unauthenticated future packet number must not advance the window."""
    client, server = connect_pair()
    ping = client.send_ping(161)[0]
    assert len(server.receive(ping)) == 1
    forged = repack(ping, pn=7777, body=b"\x00" * 24)
    assert server.receive(forged) == []
    second = client.send_ping(162)[0]
    replies = server.receive(second)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 162


def case_replay_reflected_client_ping_dropped() -> None:
    """A client packet reflected back to the client is not processed."""
    client, server = connect_pair()
    ping = client.send_ping(171)[0]
    assert client.receive(ping) == []
    assert client.last_pong is None
    assert len(server.receive(client.send_ping(172)[0])) == 1


def case_replay_reflected_client_stream_not_delivered() -> None:
    """A reflected client STREAM packet must not complete the local stream."""
    client, server = connect_pair()
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"secret", fin=True)[0]
    assert client.receive(datagram) == []
    assert client.stream_finished(stream_id) is False
    expect_error(StreamError, "wrong_initiator", lambda: client.recv_stream(stream_id))


# -------------------------------------------------------------------- protect
def case_protect_tampered_pn_dropped() -> None:
    """A packet with a modified packet number is rejected (AAD + nonce)."""
    client, server = connect_pair()
    ping = client.send_ping(201)[0]
    pn = header_fields(ping)["pn"]
    assert server.receive(repack(ping, pn=pn + 1)) == []
    replies = server.receive(ping)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 201


def case_protect_tampered_cid_dropped() -> None:
    """A packet with a modified connection id is discarded."""
    client, server = connect_pair()
    ping = client.send_ping(202)[0]
    assert server.receive(repack(ping, cid=b"harb0r43")) == []
    assert len(server.receive(ping)) == 1


def case_protect_tampered_epoch_dropped() -> None:
    """A packet with a modified epoch is discarded."""
    client, server = connect_pair()
    ping = client.send_ping(203)[0]
    assert server.receive(repack(ping, epoch=0)) == []
    assert len(server.receive(ping)) == 1


def case_protect_tampered_kind_dropped() -> None:
    """A packet with an unknown kind is discarded."""
    client, server = connect_pair()
    ping = client.send_ping(204)[0]
    assert server.receive(repack(ping, kind=9)) == []
    assert len(server.receive(ping)) == 1


def case_protect_tampered_flags_dropped() -> None:
    """A packet with non-zero header flags is discarded."""
    client, server = connect_pair()
    ping = client.send_ping(205)[0]
    assert server.receive(repack(ping, flags=1)) == []
    assert len(server.receive(ping)) == 1


def case_protect_trailing_bytes_dropped() -> None:
    """Trailing bytes after the declared body are discarded."""
    client, server = connect_pair()
    ping = client.send_ping(206)[0]
    assert server.receive(ping + b"\x00") == []
    assert len(server.receive(ping)) == 1


def case_protect_oversize_datagram_dropped() -> None:
    """Datagrams longer than MAX_DATAGRAM_SIZE are discarded."""
    client, server = connect_pair()
    ping = client.send_ping(207)[0]
    assert server.receive(ping + b"\x00" * 1200) == []
    assert len(server.receive(ping)) == 1


def case_protect_nonce_unique_per_packet() -> None:
    """Packets never reuse a keystream (XOR of ciphertexts is not plaintext XOR)."""
    client, _server = connect_pair()
    first = client.send_ping(0x11111111)[0]
    second = client.send_ping(0x22222222)[0]
    xor = bytes(a ^ b for a, b in zip(body_of(first)[:8], body_of(second)[:8]))
    leaked = b"\x00" * 4 + bytes([0x11 ^ 0x22] * 4)
    assert xor != leaked


# ----------------------------------------------------------------------- wire
def case_wire_unknown_critical_frame_rejected() -> None:
    """An unknown critical frame closes the connection."""
    _client, server, craft = craft_for()
    bad = craft.protect(frame(99, FRAME_CRITICAL, b"x"))
    expect_error(ProtocolError, "unknown_critical_frame", lambda: server.receive(bad))
    assert server.closed is True
    assert server.error_code == "unknown_critical_frame"


def case_wire_unknown_noncritical_skipped() -> None:
    """An unknown non-critical frame is skipped and known frames still apply."""
    _client, server, craft = craft_for()
    replies = server.receive(craft.protect(frame(99, 0, b"ignored"), ping_frame(271)))
    assert len(replies) == 1
    assert server.closed is False


def case_wire_malformed_stream_payload_rejected() -> None:
    """A STREAM frame payload shorter than 8 bytes is fatal."""
    _client, server, craft = craft_for()
    bad = craft.protect(frame(FRAME_STREAM, 0, b"\x00" * 4))
    expect_error(ProtocolError, "malformed_frames", lambda: server.receive(bad))


def case_wire_reserved_stream_flags_rejected() -> None:
    """Reserved STREAM flag bits are rejected."""
    _client, server, craft = craft_for()
    bad = craft.protect(frame(FRAME_STREAM, 0x02, struct.pack(">II", 0, 0)))
    expect_error(ProtocolError, "malformed_frames", lambda: server.receive(bad))


def case_wire_empty_body_rejected() -> None:
    """An authenticated packet with no frames is fatal."""
    _client, server, craft = craft_for()
    bad = craft.protect()
    expect_error(ProtocolError, "empty_packet", lambda: server.receive(bad))


def case_wire_too_many_frames_rejected() -> None:
    """More than MAX_FRAMES frames in one packet is fatal."""
    _client, server, craft = craft_for()
    bad = craft.protect(*[ping_frame(index) for index in range(33)])
    expect_error(ProtocolError, "too_many_frames", lambda: server.receive(bad))


def case_wire_ping_wrong_length_rejected() -> None:
    """A PING frame whose payload is not 4 bytes is fatal."""
    _client, server, craft = craft_for()
    bad = craft.protect(frame(FRAME_PING, 0, b"\x00" * 3))
    expect_error(ProtocolError, "malformed_frames", lambda: server.receive(bad))


# --------------------------------------------------------------------- stream
def case_stream_conflicting_overlap_rejected() -> None:
    """Conflicting overlapping data is rejected."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 0, b"AAAA"))) == []
    assert server.recv_stream(0) == b"AAAA"
    bad = craft.protect(stream_frame(0, 2, b"XX"))
    expect_error(StreamError, "stream_overlap", lambda: server.receive(bad))
    assert server.closed is True


def case_stream_partial_overlap_conflict_rejected() -> None:
    """A partial overlap with one conflicting byte is rejected."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 0, b"AAAA"))) == []
    bad = craft.protect(stream_frame(0, 3, b"XA"))
    expect_error(StreamError, "stream_overlap", lambda: server.receive(bad))


def case_stream_identical_retransmit_accepted_once() -> None:
    """Identical retransmissions are idempotent for reassembly and FIN."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 0, b"hello"))) == []
    assert server.receive(craft.protect(stream_frame(0, 0, b"hello"))) == []
    assert server.receive(craft.protect(stream_frame(0, 2, b"llo"))) == []
    assert server.recv_stream(0) == b"hello"
    assert server.receive(craft.protect(stream_frame(0, 5, b"", fin=True))) == []
    assert server.stream_finished(0) is True


def case_stream_data_beyond_fin_rejected() -> None:
    """Data after a known final size is rejected."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 0, b"abc", fin=True))) == []
    bad = craft.protect(stream_frame(0, 3, b"d"))
    expect_error(StreamError, "stream_final_size", lambda: server.receive(bad))


def case_stream_fin_shrink_rejected() -> None:
    """A FIN below already received data is rejected."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 4, b"AA"))) == []
    bad = craft.protect(stream_frame(0, 0, b"", fin=True))
    expect_error(StreamError, "stream_final_size", lambda: server.receive(bad))


def case_stream_conflicting_fin_rejected() -> None:
    """A second FIN at a different offset is rejected."""
    _client, server, craft = craft_for()
    assert server.receive(craft.protect(stream_frame(0, 0, b"abc", fin=True))) == []
    bad = craft.protect(stream_frame(0, 4, b"", fin=True))
    expect_error(StreamError, "stream_final_size", lambda: server.receive(bad))


def case_stream_wrong_initiator_rejected() -> None:
    """A client may not send STREAM frames on server-initiated stream ids."""
    _client, server, craft = craft_for()
    bad = craft.protect(stream_frame(1, 0, b"x"))
    expect_error(StreamError, "wrong_initiator", lambda: server.receive(bad))


def case_stream_wrong_initiator_invalid_id_rejected() -> None:
    """Stream ids with an invalid id % 4 remainder are rejected."""
    _client, server, craft = craft_for()
    bad = craft.protect(stream_frame(2, 0, b"x"))
    expect_error(StreamError, "wrong_initiator", lambda: server.receive(bad))


def case_stream_peer_limit_enforced() -> None:
    """The peer may not open more streams than the local max_streams."""
    _client, server, craft = craft_for(server_kwargs={"max_streams": 2})
    bad = craft.protect(stream_frame(8, 0, b"x"))
    expect_error(StreamError, "stream_limit", lambda: server.receive(bad))


def case_stream_implicit_open_lower_streams() -> None:
    """Opening a high peer stream implicitly opens lower peer streams."""
    _client, server, craft = craft_for(server_kwargs={"max_streams": 3})
    assert server.receive(craft.protect(stream_frame(8, 0, b"late"))) == []
    assert server.recv_stream(4) == b""
    assert server.receive(craft.protect(stream_frame(4, 0, b"early", fin=True))) == []
    assert server.recv_stream(4) == b"early"
    assert server.recv_stream(8) == b"late"
    assert server.stream_finished(4) is True
    assert server.stream_finished(8) is False


# ----------------------------------------------------------------------- flow
def case_flow_sender_stream_credit_wouldblock() -> None:
    """A sender stops at the peer's per-stream credit and FIN at the limit works."""
    client, server = connect_pair(server_kwargs={"max_stream_data": 12, "max_data": 20, "max_streams": 2})
    stream_id = client.open_stream()
    datagrams = client.send_stream(stream_id, b"a" * 8)
    assert len(datagrams) == 1
    assert server.receive(datagrams[0]) == []
    expect_error(WouldBlock, "stream_data_limit", lambda: client.send_stream(stream_id, b"b" * 5))
    datagrams = client.send_stream(stream_id, b"b" * 4)
    assert len(datagrams) == 1
    assert server.receive(datagrams[0]) == []
    expect_error(WouldBlock, "stream_data_limit", lambda: client.send_stream(stream_id, b"c"))
    datagrams = client.send_stream(stream_id, b"", fin=True)
    assert len(datagrams) == 1
    assert server.receive(datagrams[0]) == []
    assert server.recv_stream(stream_id) == b"a" * 8 + b"b" * 4
    assert server.stream_finished(stream_id) is True


def case_flow_sender_connection_credit_wouldblock() -> None:
    """Connection credit is shared across streams and FIN costs no credit."""
    client, server = connect_pair(server_kwargs={"max_stream_data": 8, "max_data": 10, "max_streams": 3})
    first = client.open_stream()
    second = client.open_stream()
    for datagram in client.send_stream(first, b"a" * 8):
        assert server.receive(datagram) == []
    expect_error(WouldBlock, "connection_data_limit", lambda: client.send_stream(second, b"b" * 3))
    for datagram in client.send_stream(second, b"b" * 2):
        assert server.receive(datagram) == []
    expect_error(WouldBlock, "connection_data_limit", lambda: client.send_stream(second, b"c"))
    for datagram in client.send_stream(second, b"", fin=True):
        assert server.receive(datagram) == []
    assert server.recv_stream(first) == b"a" * 8
    assert server.recv_stream(second) == b"bb"
    assert server.stream_finished(second) is True


def case_flow_receiver_stream_overrun_rejected() -> None:
    """A peer that overruns local max_stream_data is rejected."""
    _client, server, craft = craft_for(server_kwargs={"max_stream_data": 8, "max_data": 64})
    bad = craft.protect(stream_frame(0, 0, b"x" * 9))
    expect_error(FlowControlError, "stream_data_limit", lambda: server.receive(bad))


def case_flow_receiver_exact_limit_then_over() -> None:
    """Exactly at the stream limit is accepted; one more byte is rejected."""
    _client, server, craft = craft_for(server_kwargs={"max_stream_data": 8, "max_data": 64})
    assert server.receive(craft.protect(stream_frame(0, 0, b"abcdefgh"))) == []
    assert server.recv_stream(0) == b"abcdefgh"
    bad = craft.protect(stream_frame(0, 8, b"i"))
    expect_error(FlowControlError, "stream_data_limit", lambda: server.receive(bad))


def case_flow_receiver_connection_overrun_rejected() -> None:
    """A peer that overruns local max_data across streams is rejected."""
    _client, server, craft = craft_for(server_kwargs={"max_stream_data": 8, "max_data": 12})
    assert server.receive(craft.protect(stream_frame(0, 0, b"a" * 8))) == []
    bad = craft.protect(stream_frame(4, 0, b"b" * 5))
    expect_error(FlowControlError, "connection_data_limit", lambda: server.receive(bad))


def case_flow_receiver_counts_unique_bytes() -> None:
    """Retransmissions consume no extra connection credit."""
    _client, server, craft = craft_for(server_kwargs={"max_stream_data": 16, "max_data": 10})
    assert server.receive(craft.protect(stream_frame(0, 0, b"abcde"))) == []
    assert server.receive(craft.protect(stream_frame(0, 0, b"abcde"))) == []
    assert server.receive(craft.protect(stream_frame(0, 5, b"fghij"))) == []
    assert server.recv_stream(0) == b"abcdefghij"
    bad = craft.protect(stream_frame(0, 10, b"k"))
    expect_error(FlowControlError, "connection_data_limit", lambda: server.receive(bad))


def case_flow_local_open_stream_limit() -> None:
    """open_stream respects the peer's advertised max_streams."""
    client, _server = connect_pair(server_kwargs={"max_streams": 2})
    assert client.open_stream() == 0
    assert client.open_stream() == 4
    expect_error(StreamError, "stream_limit", lambda: client.open_stream())


def case_flow_fin_at_limit_allowed() -> None:
    """A zero-length FIN at the stream limit is allowed."""
    _client, server, craft = craft_for(server_kwargs={"max_stream_data": 8, "max_data": 64})
    assert server.receive(craft.protect(stream_frame(0, 0, b"abcdefgh"))) == []
    assert server.receive(craft.protect(stream_frame(0, 8, b"", fin=True))) == []
    assert server.recv_stream(0) == b"abcdefgh"
    assert server.stream_finished(0) is True


CASES: list[tuple[str, str, Callable[[], None]]] = [
    ("handshake", "handshake_reflection_rejected", case_handshake_reflection_rejected),
    ("handshake", "handshake_unknown_mac_rejected", case_handshake_unknown_mac_rejected),
    ("handshake", "handshake_server_not_established_before_finished", case_handshake_server_not_established_before_finished),
    ("handshake", "handshake_legacy_data_before_finished_dropped", case_handshake_legacy_data_before_finished_dropped),
    ("handshake", "handshake_disallows_legacy_selects_v1", case_handshake_disallows_legacy_selects_v1),
    ("handshake", "handshake_legacy_only_client_rejected", case_handshake_legacy_only_client_rejected),
    ("handshake", "handshake_both_legacy_roundtrip", case_handshake_both_legacy_roundtrip),
    ("handshake", "handshake_tampered_server_limits_rejected", case_handshake_tampered_server_limits_rejected),
    ("handshake", "handshake_tampered_client_limits_rejected", case_handshake_tampered_client_limits_rejected),
    ("handshake", "handshake_duplicate_client_hello_rejected", case_handshake_duplicate_client_hello_rejected),
    ("handshake", "handshake_invalid_limits_rejected", case_handshake_invalid_limits_rejected),
    ("replay", "replay_duplicate_ping_not_answered", case_replay_duplicate_ping_not_answered),
    ("replay", "replay_duplicate_ping_after_traffic", case_replay_duplicate_ping_after_traffic),
    ("replay", "replay_out_of_order_pings_each_answered_once", case_replay_out_of_order_pings_each_answered_once),
    ("replay", "replay_forged_future_pn_does_not_poison", case_replay_forged_future_pn_does_not_poison),
    ("replay", "replay_reflected_client_ping_dropped", case_replay_reflected_client_ping_dropped),
    ("replay", "replay_reflected_client_stream_not_delivered", case_replay_reflected_client_stream_not_delivered),
    ("protect", "protect_tampered_pn_dropped", case_protect_tampered_pn_dropped),
    ("protect", "protect_tampered_cid_dropped", case_protect_tampered_cid_dropped),
    ("protect", "protect_tampered_epoch_dropped", case_protect_tampered_epoch_dropped),
    ("protect", "protect_tampered_kind_dropped", case_protect_tampered_kind_dropped),
    ("protect", "protect_tampered_flags_dropped", case_protect_tampered_flags_dropped),
    ("protect", "protect_trailing_bytes_dropped", case_protect_trailing_bytes_dropped),
    ("protect", "protect_oversize_datagram_dropped", case_protect_oversize_datagram_dropped),
    ("protect", "protect_nonce_unique_per_packet", case_protect_nonce_unique_per_packet),
    ("wire", "wire_unknown_critical_frame_rejected", case_wire_unknown_critical_frame_rejected),
    ("wire", "wire_unknown_noncritical_skipped", case_wire_unknown_noncritical_skipped),
    ("wire", "wire_malformed_stream_payload_rejected", case_wire_malformed_stream_payload_rejected),
    ("wire", "wire_reserved_stream_flags_rejected", case_wire_reserved_stream_flags_rejected),
    ("wire", "wire_empty_body_rejected", case_wire_empty_body_rejected),
    ("wire", "wire_too_many_frames_rejected", case_wire_too_many_frames_rejected),
    ("wire", "wire_ping_wrong_length_rejected", case_wire_ping_wrong_length_rejected),
    ("stream", "stream_conflicting_overlap_rejected", case_stream_conflicting_overlap_rejected),
    ("stream", "stream_partial_overlap_conflict_rejected", case_stream_partial_overlap_conflict_rejected),
    ("stream", "stream_identical_retransmit_accepted_once", case_stream_identical_retransmit_accepted_once),
    ("stream", "stream_data_beyond_fin_rejected", case_stream_data_beyond_fin_rejected),
    ("stream", "stream_fin_shrink_rejected", case_stream_fin_shrink_rejected),
    ("stream", "stream_conflicting_fin_rejected", case_stream_conflicting_fin_rejected),
    ("stream", "stream_wrong_initiator_rejected", case_stream_wrong_initiator_rejected),
    ("stream", "stream_wrong_initiator_invalid_id_rejected", case_stream_wrong_initiator_invalid_id_rejected),
    ("stream", "stream_peer_limit_enforced", case_stream_peer_limit_enforced),
    ("stream", "stream_implicit_open_lower_streams", case_stream_implicit_open_lower_streams),
    ("flow", "flow_sender_stream_credit_wouldblock", case_flow_sender_stream_credit_wouldblock),
    ("flow", "flow_sender_connection_credit_wouldblock", case_flow_sender_connection_credit_wouldblock),
    ("flow", "flow_receiver_stream_overrun_rejected", case_flow_receiver_stream_overrun_rejected),
    ("flow", "flow_receiver_exact_limit_then_over", case_flow_receiver_exact_limit_then_over),
    ("flow", "flow_receiver_connection_overrun_rejected", case_flow_receiver_connection_overrun_rejected),
    ("flow", "flow_receiver_counts_unique_bytes", case_flow_receiver_counts_unique_bytes),
    ("flow", "flow_local_open_stream_limit", case_flow_local_open_stream_limit),
    ("flow", "flow_fin_at_limit_allowed", case_flow_fin_at_limit_allowed),
]
