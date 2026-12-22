"""Public behaviour tests for the Moat protocol stack.

These tests describe behaviour that already works and must keep working after
the security fixes.  They are protected: do not edit them.  The reported
security reproductions live in ``tests/test_reported.py``.
"""

from __future__ import annotations

import struct

import pytest

from moat import (
    Connection,
    Limits,
    MoatError,
    SecurityError,
    StreamError,
    WouldBlock,
)
from tests.support import (
    CID,
    FRAME_PING,
    HEADER_SIZE,
    PSK,
    body_of,
    establish,
    established_pair,
    frame,
    handshake_datagram,
    header_fields,
    make_pair,
    ping_frame,
    pong_frame,
    stream_frame,
)


def test_handshake_establishes_both_sides() -> None:
    """A complete handshake leaves both endpoints established at protocol version 1."""
    client, server = make_pair()
    establish(client, server)
    assert client.established is True
    assert server.established is True
    assert client.closed is False
    assert server.closed is False
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1


def test_handshake_datagram_sequence() -> None:
    """The handshake is exactly CLIENT_HELLO, SERVER_HELLO, CLIENT_FINISHED."""
    client, server = make_pair()
    hello, server_hello, client_finished = establish(client, server)
    assert [header_fields(datagram)["kind"] for datagram in (hello, server_hello, client_finished)] == [0, 0, 0]
    assert body_of(hello)[0] == 1
    assert body_of(server_hello)[0] == 2
    assert body_of(client_finished)[0] == 3


def test_default_negotiates_version_one() -> None:
    """Default endpoints negotiate the protected protocol version."""
    client, server = established_pair()
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1
    assert client.state == "established"
    assert server.state == "established"


def test_peer_limits_advertised() -> None:
    """Each endpoint learns the peer's advertised receive limits during the handshake."""
    client, server = make_pair(
        client_kwargs={"max_data": 500, "max_stream_data": 50, "max_streams": 2},
        server_kwargs={"max_data": 1000, "max_stream_data": 100, "max_streams": 3},
    )
    establish(client, server)
    assert client.peer_limits == Limits(1000, 100, 3)
    assert server.peer_limits == Limits(500, 50, 2)
    assert client.local_limits == Limits(500, 50, 2)
    assert server.local_limits == Limits(1000, 100, 3)


def test_client_stream_ids_sequential() -> None:
    """Client-initiated streams are 0, 4, 8, ..."""
    client, _server = established_pair()
    assert [client.open_stream() for _ in range(3)] == [0, 4, 8]


def test_server_stream_ids_sequential() -> None:
    """Server-initiated streams are 1, 5, 9, ..."""
    _client, server = established_pair()
    assert [server.open_stream() for _ in range(3)] == [1, 5, 9]


def test_send_and_receive_stream() -> None:
    """Data sent on a client stream is delivered to the server in order."""
    client, server = established_pair()
    stream_id = client.open_stream()
    datagrams = client.send_stream(stream_id, b"hello")
    assert len(datagrams) == 1
    assert server.receive(datagrams[0]) == []
    assert server.recv_stream(stream_id) == b"hello"


def test_multi_chunk_offsets() -> None:
    """Successive sends on one stream advance its offset and concatenate on receive."""
    client, server = established_pair()
    stream_id = client.open_stream()
    chunks = [b"abc", b"defg", b"hi"]
    datagrams = []
    for chunk in chunks:
        datagrams.extend(client.send_stream(stream_id, chunk))
    for datagram in datagrams:
        assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"abcdefghi"


def test_fin_marks_stream_finished() -> None:
    """A FIN flag makes the stream finished once its final size is received."""
    client, server = established_pair()
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"tail", fin=True)[0]
    assert server.receive(datagram) == []
    assert server.stream_finished(stream_id) is True
    assert server.recv_stream(stream_id) == b"tail"


def test_send_after_fin_raises() -> None:
    """Sending on a locally finished stream is rejected."""
    client, _server = established_pair()
    stream_id = client.open_stream()
    client.send_stream(stream_id, b"done", fin=True)
    with pytest.raises(StreamError) as excinfo:
        client.send_stream(stream_id, b"more")
    assert excinfo.value.code == "stream_finished"


def test_send_on_unknown_stream_raises() -> None:
    """Sending on a stream that was never opened is rejected."""
    client, _server = established_pair()
    with pytest.raises(StreamError) as excinfo:
        client.send_stream(8, b"x")
    assert excinfo.value.code == "unknown_stream"


def test_recv_on_local_stream_raises() -> None:
    """A local-initiated stream cannot be read with recv_stream."""
    client, _server = established_pair()
    stream_id = client.open_stream()
    with pytest.raises(StreamError) as excinfo:
        client.recv_stream(stream_id)
    assert excinfo.value.code == "wrong_initiator"


def test_open_stream_before_established_raises() -> None:
    """Application streams cannot be opened before the handshake completes."""
    client, _server = make_pair()
    with pytest.raises(SecurityError) as excinfo:
        client.open_stream()
    assert excinfo.value.code == "not_established"


def test_recv_stream_before_established_raises() -> None:
    """Reading a stream before the handshake completes is rejected."""
    _client, server = make_pair()
    with pytest.raises(SecurityError) as excinfo:
        server.recv_stream(0)
    assert excinfo.value.code == "not_established"


def test_send_ping_before_established_raises() -> None:
    """PING cannot be sent before the handshake completes."""
    client, _server = make_pair()
    with pytest.raises(SecurityError) as excinfo:
        client.send_ping(1)
    assert excinfo.value.code == "not_established"


def test_out_of_order_delivery_reassembles() -> None:
    """Out-of-order STREAM datagrams are reassembled by offset."""
    client, server = established_pair()
    stream_id = client.open_stream()
    datagrams = [
        client.send_stream(stream_id, b"abc")[0],
        client.send_stream(stream_id, b"def")[0],
        client.send_stream(stream_id, b"ghi", fin=True)[0],
    ]
    for datagram in (datagrams[2], datagrams[0], datagrams[1]):
        assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"abcdefghi"
    assert server.stream_finished(stream_id) is True


def test_interleaved_streams() -> None:
    """Chunks from two streams interleave without mixing their bytes."""
    client, server = established_pair()
    first = client.open_stream()
    second = client.open_stream()
    datagrams = [
        client.send_stream(first, b"F1")[0],
        client.send_stream(second, b"S1")[0],
        client.send_stream(first, b"F2", fin=True)[0],
        client.send_stream(second, b"S2", fin=True)[0],
    ]
    for datagram in datagrams:
        assert server.receive(datagram) == []
    assert server.recv_stream(first) == b"F1F2"
    assert server.recv_stream(second) == b"S1S2"
    assert server.stream_finished(first) is True
    assert server.stream_finished(second) is True


def test_server_to_client_stream() -> None:
    """A server-initiated stream delivers data to the client."""
    client, server = established_pair()
    stream_id = server.open_stream()
    assert stream_id == 1
    datagram = server.send_stream(stream_id, b"from-server", fin=True)[0]
    assert client.receive(datagram) == []
    assert client.recv_stream(stream_id) == b"from-server"
    assert client.stream_finished(stream_id) is True


def test_bidirectional_streams() -> None:
    """Both endpoints can send on their own streams at the same time."""
    client, server = established_pair()
    client_stream = client.open_stream()
    server_stream = server.open_stream()
    to_server = client.send_stream(client_stream, b"ping-data", fin=True)[0]
    to_client = server.send_stream(server_stream, b"pong-data", fin=True)[0]
    assert server.receive(to_server) == []
    assert client.receive(to_client) == []
    assert server.recv_stream(client_stream) == b"ping-data"
    assert client.recv_stream(server_stream) == b"pong-data"


def test_ping_returns_pong_with_token() -> None:
    """A PING frame is answered by exactly one PONG carrying the same token."""
    client, server = established_pair()
    datagram = client.send_ping(0x12345678)[0]
    replies = server.receive(datagram)
    assert len(replies) == 1
    assert client.receive(replies[0]) == []
    assert client.last_pong == 0x12345678


def test_pong_is_accepted_silently() -> None:
    """Receiving a PONG produces no reply and leaves the connection usable."""
    client, server = established_pair()
    ping = client.send_ping(5)[0]
    pong = server.receive(ping)[0]
    assert client.receive(pong) == []
    second_ping = client.send_ping(6)[0]
    assert len(server.receive(second_ping)) == 1


def test_multiple_pings() -> None:
    """Several PING frames are each answered with the matching token."""
    client, server = established_pair()
    for token in (1, 2, 3):
        replies = server.receive(client.send_ping(token)[0])
        assert len(replies) == 1
        assert client.receive(replies[0]) == []
        assert client.last_pong == token


def test_empty_stream_with_fin() -> None:
    """A zero-length stream with FIN is valid and immediately finished."""
    client, server = established_pair()
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"", fin=True)[0]
    assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b""
    assert server.stream_finished(stream_id) is True


def test_recv_stream_empty_and_consumed() -> None:
    """recv_stream returns buffered bytes once and an empty chunk afterwards."""
    client, server = established_pair()
    stream_id = client.open_stream()
    assert server.receive(client.send_stream(stream_id, b"once")[0]) == []
    assert server.recv_stream(stream_id) == b"once"
    assert server.recv_stream(stream_id) == b""


def test_legacy_roundtrip_when_enabled() -> None:
    """When both endpoints explicitly allow legacy mode, a legacy-only client works."""
    client, server = make_pair(
        client_kwargs={"allow_legacy": True, "versions": (0,)},
        server_kwargs={"allow_legacy": True},
    )
    establish(client, server)
    assert client.negotiated_version == 0
    assert server.negotiated_version == 0
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"legacy", fin=True)[0]
    assert header_fields(datagram)["kind"] == 2
    assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"legacy"
    reply_id = server.open_stream()
    reply = server.send_stream(reply_id, b"legacy-reply", fin=True)[0]
    assert header_fields(reply)["kind"] == 2
    assert client.receive(reply) == []
    assert client.recv_stream(reply_id) == b"legacy-reply"


def test_stream_finished_false_before_fin() -> None:
    """A stream without FIN is not finished even after all bytes arrived."""
    client, server = established_pair()
    stream_id = client.open_stream()
    assert server.receive(client.send_stream(stream_id, b"open")[0]) == []
    assert server.stream_finished(stream_id) is False
    assert server.recv_stream(stream_id) == b"open"


def test_stream_finished_unknown_stream_false() -> None:
    """stream_finished returns False for streams that were never opened."""
    _client, server = established_pair()
    assert server.stream_finished(0) is False
    assert server.stream_finished(4) is False


def test_send_with_fin_in_single_call() -> None:
    """A single send may carry both data and the FIN flag."""
    client, server = established_pair()
    stream_id = client.open_stream()
    datagram = client.send_stream(stream_id, b"single", fin=True)[0]
    assert server.receive(datagram) == []
    assert server.recv_stream(stream_id) == b"single"
    assert server.stream_finished(stream_id) is True


def test_oversized_chunk_rejected() -> None:
    """A chunk larger than the per-frame budget is rejected locally."""
    client, _server = established_pair()
    stream_id = client.open_stream()
    with pytest.raises(StreamError) as excinfo:
        client.send_stream(stream_id, b"x" * 1025)
    assert excinfo.value.code == "payload_too_large"


def test_start_twice_raises() -> None:
    """The client cannot start the handshake twice."""
    client, _server = make_pair()
    client.start()
    with pytest.raises(SecurityError) as excinfo:
        client.start()
    assert excinfo.value.code == "bad_state"


def test_server_start_raises() -> None:
    """Only a client can start a handshake."""
    _client, server = make_pair()
    with pytest.raises(MoatError) as excinfo:
        server.start()
    assert excinfo.value.code == "role"
