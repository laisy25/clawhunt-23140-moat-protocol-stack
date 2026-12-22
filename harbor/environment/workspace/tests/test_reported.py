"""Minimal reproductions of the reported Moat security findings.

Each test below fails on the unmodified starter and must pass once the root
causes in ``moat/**`` are fixed.  They follow ``docs/SECURITY_ADVISORY.md``;
they are protected (do not edit them) and are only a starting point — the
hidden acceptance suite exercises different connection ids, stream layouts,
packet numbers, frame mixes and ordering.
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
    FRAME_STREAM,
    HEADER_SIZE,
    PSK,
    SH_MAX_DATA_OFFSET,
    RawClient,
    body_of,
    establish,
    established_pair,
    frame,
    header_fields,
    make_pair,
    parse_server_hello,
    patch,
    repack,
    stream_frame,
)


def test_reported_unauthenticated_finished_rejected() -> None:
    """A CLIENT_FINISHED with an attacker-chosen MAC must be rejected."""
    _client, server = make_pair()
    raw = RawClient()
    reply = server.receive(raw.hello())
    assert len(reply) == 1
    forged = raw.finish(reply[0], override_mac=b"\x00" * 32)
    with pytest.raises(SecurityError) as excinfo:
        server.receive(forged)
    assert excinfo.value.code == "bad_mac"
    assert server.established is False
    assert server.closed is True


def test_reported_reflection_rejected() -> None:
    """The server's own handshake MAC cannot be reflected back as client_mac."""
    _client, server = make_pair()
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    parsed = parse_server_hello(server_hello)
    reflected = raw.finish(server_hello, override_mac=parsed["server_mac"])
    with pytest.raises(SecurityError) as excinfo:
        server.receive(reflected)
    assert excinfo.value.code == "bad_mac"
    assert server.established is False


def test_reported_no_establishment_before_finished() -> None:
    """SERVER_HELLO alone must not establish the server or admit application data."""
    _client, server = make_pair()
    raw = RawClient()
    replies = server.receive(raw.hello())
    assert len(replies) == 1
    assert server.established is False
    assert server.state == "handshaking"
    plaintext = raw.legacy(1, stream_frame(0, 0, b"pwn", fin=True))
    assert server.receive(plaintext) == []
    assert server.established is False
    with pytest.raises(MoatError):
        server.recv_stream(0)


def test_reported_downgrade_and_legacy_rejected() -> None:
    """A legacy-capable client must still negotiate version 1 with a strict server."""
    client, server = make_pair(client_kwargs={"allow_legacy": True})
    establish(client, server)
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"topsecret")[0]
    assert header_fields(datagram)["kind"] == 1
    assert b"topsecret" not in datagram


def test_reported_legacy_only_client_rejected() -> None:
    """A server that did not enable legacy mode rejects a legacy-only client."""
    raw = RawClient(version_min=0, version_max=0)
    server = Connection("server", PSK, CID)
    with pytest.raises(SecurityError) as excinfo:
        server.receive(raw.hello())
    assert excinfo.value.code == "no_common_version"
    assert server.established is False


def test_reported_bad_limits_rejected() -> None:
    """A CLIENT_HELLO that advertises a zero flow-control limit is rejected."""
    raw = RawClient(max_data=0)
    server = Connection("server", PSK, CID)
    with pytest.raises(SecurityError) as excinfo:
        server.receive(raw.hello())
    assert excinfo.value.code == "bad_limits"


def test_reported_handshake_transcript_binding() -> None:
    """Tampering with either hello breaks the handshake MAC."""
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


def test_reported_replay_and_window_poisoning() -> None:
    """Duplicates are dropped and an unauthenticated future packet number cannot poison the window."""
    client, server = established_pair()
    ping = client.send_ping(11)[0]
    first = server.receive(ping)
    assert len(first) == 1
    assert client.receive(first[0]) == []
    assert client.last_pong == 11
    assert server.receive(ping) == []
    forged = repack(ping, pn=9000, body=b"\x00" * 24)
    assert server.receive(forged) == []
    second = client.send_ping(12)[0]
    replies = server.receive(second)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 12


def test_reported_header_auth_direction_and_nonce() -> None:
    """Headers are authenticated, reflected packets are dropped and nonces never repeat."""
    client, server = established_pair()
    ping = client.send_ping(21)[0]
    pn = header_fields(ping)["pn"]
    variants = [
        ping + b"\x00",
        repack(ping, cid=b"XXXXXXXX"),
        repack(ping, pn=pn + 1),
        repack(ping, flags=1),
        repack(ping, kind=9),
    ]
    for bad in variants:
        assert server.receive(bad) == []
    assert len(server.receive(ping)) == 1

    ping2 = client.send_ping(22)[0]
    assert client.receive(ping2) == []

    first = client.send_ping(0x11111111)[0]
    second = client.send_ping(0x22222222)[0]
    xor = bytes(a ^ b for a, b in zip(body_of(first)[:8], body_of(second)[:8]))
    leaked = b"\x00" * 4 + bytes([0x11 ^ 0x22] * 4)
    assert xor != leaked


def test_reported_stream_overlap_and_lifecycle() -> None:
    """Conflicting retransmissions, data beyond FIN and peer stream misuse are rejected."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.receive(raw.finish(server_hello)) == []
    assert server.receive(raw.protect(1, stream_frame(0, 0, b"AAAA"))) == []
    assert server.recv_stream(0) == b"AAAA"
    with pytest.raises(StreamError) as excinfo:
        server.receive(raw.protect(2, stream_frame(0, 2, b"XX")))
    assert excinfo.value.code == "stream_overlap"

    server2 = Connection("server", PSK, CID)
    raw2 = RawClient()
    server_hello2 = server2.receive(raw2.hello())[0]
    assert server2.receive(raw2.finish(server_hello2)) == []
    assert server2.receive(raw2.protect(1, stream_frame(0, 0, b"abc", fin=True))) == []
    with pytest.raises(StreamError) as excinfo2:
        server2.receive(raw2.protect(2, stream_frame(0, 3, b"d")))
    assert excinfo2.value.code == "stream_final_size"

    server3 = Connection("server", PSK, CID)
    raw3 = RawClient()
    server_hello3 = server3.receive(raw3.hello())[0]
    assert server3.receive(raw3.finish(server_hello3)) == []
    with pytest.raises(StreamError) as excinfo3:
        server3.receive(raw3.protect(1, stream_frame(1, 0, b"x")))
    assert excinfo3.value.code == "wrong_initiator"


def test_reported_flow_control_limits() -> None:
    """Senders respect the peer's credit and receivers reject overruns."""
    client, server = make_pair(server_kwargs={"max_stream_data": 12, "max_data": 20, "max_streams": 2})
    establish(client, server)
    stream_id = client.open_stream()
    assert len(client.send_stream(stream_id, b"a" * 8)) == 1
    with pytest.raises(WouldBlock):
        client.send_stream(stream_id, b"b" * 5)
    assert len(client.send_stream(stream_id, b"b" * 4)) == 1
    with pytest.raises(WouldBlock):
        client.send_stream(stream_id, b"c")

    server2 = Connection("server", PSK, CID, max_stream_data=8, max_data=64, max_streams=2)
    raw = RawClient()
    server_hello = server2.receive(raw.hello())[0]
    assert server2.receive(raw.finish(server_hello)) == []
    with pytest.raises(MoatError) as excinfo:
        server2.receive(raw.protect(1, stream_frame(0, 0, b"x" * 9)))
    assert excinfo.value.code == "stream_data_limit"


def test_reported_wire_hardening() -> None:
    """Unknown critical frames, empty bodies and malformed frames are fatal."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.receive(raw.finish(server_hello)) == []
    critical = raw.protect(1, frame(99, FRAME_CRITICAL, b"x"))
    with pytest.raises(ProtocolError) as excinfo:
        server.receive(critical)
    assert excinfo.value.code == "unknown_critical_frame"

    server2 = Connection("server", PSK, CID)
    raw2 = RawClient()
    server_hello2 = server2.receive(raw2.hello())[0]
    assert server2.receive(raw2.finish(server_hello2)) == []
    with pytest.raises(ProtocolError) as excinfo2:
        server2.receive(raw2.protect(1))
    assert excinfo2.value.code == "empty_packet"

    server3 = Connection("server", PSK, CID)
    raw3 = RawClient()
    server_hello3 = server3.receive(raw3.hello())[0]
    assert server3.receive(raw3.finish(server_hello3)) == []
    truncated_stream = raw3.protect(1, frame(FRAME_STREAM, 0, b"\x00" * 4))
    with pytest.raises(ProtocolError) as excinfo3:
        server3.receive(truncated_stream)
    assert excinfo3.value.code == "malformed_frames"
