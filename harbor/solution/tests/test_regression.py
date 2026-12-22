"""Black-box regression tests for the Moat security fixes.

These tests use only the public ``moat`` API, ``tests.support`` and the
standard library.  They cover the five findings in
``docs/SECURITY_ADVISORY.md`` and their variants, and are written to fail on
partial fixes that leave one finding area unfixed.
"""

from __future__ import annotations

import struct

import pytest

from moat import (
    Connection,
    MoatError,
    ProtocolError,
    SecurityError,
    StreamError,
    WouldBlock,
)
from tests.support import (
    CH_MAX_STREAMS_OFFSET,
    CID,
    FRAME_CRITICAL,
    FRAME_PING,
    FRAME_STREAM,
    PSK,
    SH_MAX_DATA_OFFSET,
    RawClient,
    body_of,
    establish,
    established_pair,
    frame,
    header_fields,
    make_pair,
    patch,
    ping_frame,
    repack,
    stream_frame,
)


def _raw_connected(server_kwargs: dict | None = None) -> tuple[Connection, RawClient]:
    """Create a server and complete a SPEC handshake with a raw client."""
    server = Connection("server", PSK, CID, **(server_kwargs or {}))
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.receive(raw.finish(server_hello)) == []
    return server, raw


# ------------------------------------------------------------- FINDING 1: handshake
def test_regression_rejects_unverified_client_finished() -> None:
    """A CLIENT_FINISHED whose MAC was not produced by the PSK holder is rejected."""
    for fake in (b"\x00" * 32, b"\xff" * 32, bytes(range(32))):
        _client, server = make_pair()
        raw = RawClient()
        server_hello = server.receive(raw.hello())[0]
        with pytest.raises(SecurityError) as excinfo:
            server.receive(raw.finish(server_hello, override_mac=fake))
        assert excinfo.value.code == "bad_mac"
        assert server.established is False
        assert server.closed is True


def test_regression_reflection_rejected() -> None:
    """The server MAC cannot be reflected back as the client MAC."""
    _client, server = make_pair()
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    reflected = raw.finish(server_hello, override_mac=server_hello[-32:])
    with pytest.raises(SecurityError) as excinfo:
        server.receive(reflected)
    assert excinfo.value.code == "bad_mac"
    assert server.established is False
    assert excinfo.value.code == "bad_mac"


def test_regression_server_waits_for_client_finished() -> None:
    """The server must not be established, and must drop legacy data, before FINISHED."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.established is False
    assert server.state == "handshaking"
    legacy = raw.legacy(1, stream_frame(0, 0, b"pwn", fin=True))
    assert server.receive(legacy) == []
    assert server.established is False
    with pytest.raises(MoatError):
        server.recv_stream(0)
    assert server.receive(raw.finish(server_hello)) == []
    assert server.established is True
    assert server.state == "established"


def test_regression_downgrade_selects_highest_common_version() -> None:
    """Legacy-capable clients get version 1; strict servers reject legacy-only clients."""
    client, server = make_pair(client_kwargs={"allow_legacy": True})
    establish(client, server)
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"payload")[0]
    assert header_fields(datagram)["kind"] == 1
    assert b"payload" not in datagram

    raw = RawClient(version_min=0, version_max=0)
    strict = Connection("server", PSK, CID)
    with pytest.raises(SecurityError) as excinfo:
        strict.receive(raw.hello())
    assert excinfo.value.code == "no_common_version"
    assert strict.established is False

    legacy_client, legacy_server = make_pair(
        client_kwargs={"allow_legacy": True, "versions": (0,)},
        server_kwargs={"allow_legacy": True},
    )
    establish(legacy_client, legacy_server)
    assert legacy_client.negotiated_version == 0
    assert legacy_server.negotiated_version == 0


def test_regression_handshake_macs_bind_transcript() -> None:
    """Tampering with hello fields breaks the handshake MAC in either direction."""
    client, server = make_pair()
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    tampered_server = patch(server_hello, SH_MAX_DATA_OFFSET, struct.pack(">I", 1 << 20))
    with pytest.raises(SecurityError) as excinfo:
        client.receive(tampered_server)
    assert excinfo.value.code == "bad_mac"

    client2, server2 = make_pair()
    hello2 = client2.start()[0]
    tampered_hello = patch(hello2, CH_MAX_STREAMS_OFFSET, struct.pack(">H", 2))
    server_hello2 = server2.receive(tampered_hello)[0]
    with pytest.raises(SecurityError) as excinfo2:
        client2.receive(server_hello2)
    assert excinfo2.value.code == "bad_mac"


def test_regression_rejects_bad_limits_and_replayed_hello() -> None:
    """Zero limits are rejected, and a replayed CLIENT_HELLO cannot renegotiate."""
    raw = RawClient(max_data=0)
    server = Connection("server", PSK, CID)
    with pytest.raises(SecurityError) as excinfo:
        server.receive(raw.hello())
    assert excinfo.value.code == "bad_limits"

    client, server2 = make_pair()
    hello, _server_hello, _client_finished = establish(client, server2)
    with pytest.raises(SecurityError) as excinfo2:
        server2.receive(hello)
    assert excinfo2.value.code == "bad_state"


# --------------------------------------------------- FINDING 2: replay and protection
def test_regression_rejects_duplicate_packets() -> None:
    """A replayed PING produces no second PONG."""
    client, server = established_pair()
    ping = client.send_ping(31)[0]
    first = server.receive(ping)
    assert len(first) == 1
    assert client.receive(first[0]) == []
    assert client.last_pong == 31
    assert server.receive(ping) == []
    assert server.receive(ping) == []


def test_regression_answers_out_of_order_packets_once() -> None:
    """Out-of-order packet numbers within the window are each accepted once."""
    client, server = established_pair()
    pings = [client.send_ping(token)[0] for token in (41, 42, 43)]
    for datagram in (pings[2], pings[0], pings[1]):
        replies = server.receive(datagram)
        assert len(replies) == 1
    for datagram in pings:
        assert server.receive(datagram) == []


def test_regression_forged_future_pn_does_not_poison_window() -> None:
    """An unauthenticated future packet number never advances the replay window."""
    client, server = established_pair()
    ping = client.send_ping(51)[0]
    assert len(server.receive(ping)) == 1
    forged = repack(ping, pn=9000, body=b"\x00" * 24)
    assert server.receive(forged) == []
    second = client.send_ping(52)[0]
    replies = server.receive(second)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 52


def test_regression_reflected_packets_are_dropped() -> None:
    """Traffic cannot be reflected back to its sender."""
    client, server = established_pair()
    ping = client.send_ping(61)[0]
    assert client.receive(ping) == []
    stream_id = client.open_stream()
    data = client.send_stream(stream_id, b"secret")[0]
    assert client.receive(data) == []
    with pytest.raises(StreamError) as excinfo:
        client.recv_stream(stream_id)
    assert excinfo.value.code == "wrong_initiator"


def test_regression_headers_are_authenticated() -> None:
    """Tampered headers, trailing bytes and oversized datagrams are discarded."""
    client, server = established_pair()
    ping = client.send_ping(71)[0]
    pn = header_fields(ping)["pn"]
    framed = ping + b"\x00"
    variants = [
        framed,
        ping + b"\x00" * 1100,
        repack(ping, cid=b"XXXXXXXX"),
        repack(ping, pn=pn + 1),
        repack(ping, epoch=0),
        repack(ping, kind=9),
        repack(ping, flags=1),
        repack(ping, body_len=len(body_of(ping)) + 1),
    ]
    for bad in variants:
        assert server.receive(bad) == []
    replies = server.receive(ping)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 71


def test_regression_nonce_is_unique_per_packet() -> None:
    """Two packets must never reuse the same keystream."""
    client, _server = established_pair()
    first = client.send_ping(0x11111111)[0]
    second = client.send_ping(0x22222222)[0]
    xor = bytes(a ^ b for a, b in zip(body_of(first)[:8], body_of(second)[:8]))
    leaked = b"\x00" * 4 + bytes([0x11 ^ 0x22] * 4)
    assert xor != leaked


def test_regression_legacy_frames_rejected_on_version_one() -> None:
    """Plaintext legacy frames are ignored on a version-1 connection."""
    server, raw = _raw_connected()
    legacy = raw.legacy(1, stream_frame(0, 0, b"pwn", fin=True))
    assert server.receive(legacy) == []
    assert server.stream_finished(0) is False
    with pytest.raises(StreamError):
        server.recv_stream(0)


# ------------------------------------------------------- FINDING 3: stream integrity
def test_regression_rejects_conflicting_overlap() -> None:
    """Conflicting overlapping data is rejected; identical retransmits are idempotent."""
    server, raw = _raw_connected()
    assert server.receive(raw.protect(1, stream_frame(0, 0, b"AAAA"))) == []
    assert server.receive(raw.protect(2, stream_frame(0, 2, b"AA"))) == []
    assert server.receive(raw.protect(3, stream_frame(0, 4, b"BB"))) == []
    assert server.recv_stream(0) == b"AAAABB"
    with pytest.raises(StreamError) as excinfo:
        server.receive(raw.protect(4, stream_frame(0, 1, b"Z")))
    assert excinfo.value.code == "stream_overlap"
    assert server.closed is True


def test_regression_enforces_final_size() -> None:
    """Frames beyond FIN, conflicting FINs and shrinking FINs are rejected."""
    server, raw = _raw_connected()
    assert server.receive(raw.protect(1, stream_frame(0, 0, b"abc", fin=True))) == []
    assert server.stream_finished(0) is True
    with pytest.raises(StreamError) as excinfo:
        server.receive(raw.protect(2, stream_frame(0, 3, b"d")))
    assert excinfo.value.code == "stream_final_size"

    server2, raw2 = _raw_connected()
    assert server2.receive(raw2.protect(1, stream_frame(0, 4, b"AA"))) == []
    with pytest.raises(StreamError) as excinfo2:
        server2.receive(raw2.protect(2, stream_frame(0, 0, b"", fin=True)))
    assert excinfo2.value.code == "stream_final_size"

    server3, raw3 = _raw_connected()
    assert server3.receive(raw3.protect(1, stream_frame(0, 0, b"abc", fin=True))) == []
    with pytest.raises(StreamError) as excinfo3:
        server3.receive(raw3.protect(2, stream_frame(0, 4, b"", fin=True)))
    assert excinfo3.value.code == "stream_final_size"


def test_regression_enforces_stream_initiator_and_limits() -> None:
    """Peer streams must be peer-initiated and respect max_streams."""
    server, raw = _raw_connected()
    with pytest.raises(StreamError) as excinfo:
        server.receive(raw.protect(1, stream_frame(1, 0, b"x")))
    assert excinfo.value.code == "wrong_initiator"
    assert server.closed is True

    server2, raw2 = _raw_connected({"max_streams": 2})
    with pytest.raises(StreamError) as excinfo2:
        server2.receive(raw2.protect(1, stream_frame(8, 0, b"x")))
    assert excinfo2.value.code == "stream_limit"

    server3, raw3 = _raw_connected({"max_streams": 3})
    assert server3.receive(raw3.protect(1, stream_frame(8, 0, b"late"))) == []
    assert server3.recv_stream(4) == b""
    assert server3.receive(raw3.protect(2, stream_frame(4, 0, b"early", fin=True))) == []
    assert server3.recv_stream(4) == b"early"
    assert server3.recv_stream(8) == b"late"


# ---------------------------------------------------------- FINDING 4: flow control
def test_regression_sender_respects_stream_credit() -> None:
    """A sender stops at the peer's per-stream credit without consuming offsets."""
    client, server = make_pair(
        server_kwargs={"max_stream_data": 12, "max_data": 20, "max_streams": 2}
    )
    establish(client, server)
    stream_id = client.open_stream()
    for datagram in client.send_stream(stream_id, b"a" * 8):
        assert server.receive(datagram) == []
    with pytest.raises(WouldBlock):
        client.send_stream(stream_id, b"b" * 5)
    for datagram in client.send_stream(stream_id, b"b" * 4):
        assert server.receive(datagram) == []
    with pytest.raises(WouldBlock):
        client.send_stream(stream_id, b"c")
    for datagram in client.send_stream(stream_id, b"", fin=True):
        assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"a" * 8 + b"b" * 4
    assert server.stream_finished(stream_id) is True
    assert client.open_stream() == 4
    with pytest.raises(StreamError) as excinfo:
        client.open_stream()
    assert excinfo.value.code == "stream_limit"


def test_regression_sender_respects_connection_credit() -> None:
    """Connection credit is shared by all streams and FIN costs no credit."""
    client, server = make_pair(
        server_kwargs={"max_stream_data": 8, "max_data": 10, "max_streams": 3}
    )
    establish(client, server)
    first = client.open_stream()
    second = client.open_stream()
    for datagram in client.send_stream(first, b"a" * 8):
        assert server.receive(datagram) == []
    with pytest.raises(WouldBlock):
        client.send_stream(second, b"b" * 3)
    for datagram in client.send_stream(second, b"b" * 2):
        assert server.receive(datagram) == []
    with pytest.raises(WouldBlock):
        client.send_stream(second, b"c")
    for datagram in client.send_stream(second, b"", fin=True):
        assert server.receive(datagram) == []
    assert server.recv_stream(first) == b"a" * 8
    assert server.recv_stream(second) == b"bb"
    assert server.stream_finished(second) is True


def test_regression_receiver_enforces_credit() -> None:
    """A peer cannot exceed the advertised stream or connection credit."""
    server, raw = _raw_connected({"max_stream_data": 8, "max_data": 64})
    with pytest.raises(MoatError) as excinfo:
        server.receive(raw.protect(1, stream_frame(0, 0, b"x" * 9)))
    assert excinfo.value.code == "stream_data_limit"

    server2, raw2 = _raw_connected({"max_stream_data": 8, "max_data": 12})
    assert server2.receive(raw2.protect(1, stream_frame(0, 0, b"a" * 8))) == []
    with pytest.raises(MoatError) as excinfo2:
        server2.receive(raw2.protect(2, stream_frame(4, 0, b"b" * 5)))
    assert excinfo2.value.code == "connection_data_limit"

    server3, raw3 = _raw_connected({"max_stream_data": 16, "max_data": 10})
    assert server3.receive(raw3.protect(1, stream_frame(0, 0, b"abcde"))) == []
    assert server3.receive(raw3.protect(2, stream_frame(0, 0, b"abcde"))) == []
    assert server3.receive(raw3.protect(3, stream_frame(0, 5, b"fghij"))) == []
    assert server3.recv_stream(0) == b"abcdefghij"
    with pytest.raises(MoatError) as excinfo3:
        server3.receive(raw3.protect(4, stream_frame(0, 10, b"k")))
    assert excinfo3.value.code == "connection_data_limit"


# ------------------------------------------------------- FINDING 5: wire hardening
def test_regression_rejects_malformed_authenticated_frames() -> None:
    """Authenticated frames with bad shapes, unknown critical types or excess count are fatal."""
    server, raw = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo:
        server.receive(raw.protect(1, frame(99, FRAME_CRITICAL, b"x")))
    assert excinfo.value.code == "unknown_critical_frame"

    server2, raw2 = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo2:
        server2.receive(raw2.protect(1, frame(FRAME_STREAM, 0, b"\x00" * 4)))
    assert excinfo2.value.code == "malformed_frames"

    server3, raw3 = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo3:
        server3.receive(raw3.protect(1))
    assert excinfo3.value.code == "empty_packet"

    server4, raw4 = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo4:
        server4.receive(raw4.protect(1, *[ping_frame(index) for index in range(33)]))
    assert excinfo4.value.code == "too_many_frames"

    server5, raw5 = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo5:
        server5.receive(raw5.protect(1, frame(FRAME_PING, 0, b"\x00" * 3)))
    assert excinfo5.value.code == "malformed_frames"

    server6, raw6 = _raw_connected()
    with pytest.raises(ProtocolError) as excinfo6:
        server6.receive(raw6.protect(1, frame(FRAME_STREAM, 0x02, struct.pack(">II", 0, 0))))
    assert excinfo6.value.code == "malformed_frames"


def test_regression_skips_unknown_noncritical_frames() -> None:
    """Unknown non-critical frames are skipped while known frames still apply."""
    server, raw = _raw_connected()
    datagram = raw.protect(1, frame(99, 0, b"ignored"), ping_frame(81))
    replies = server.receive(datagram)
    assert len(replies) == 1
    assert server.closed is False
