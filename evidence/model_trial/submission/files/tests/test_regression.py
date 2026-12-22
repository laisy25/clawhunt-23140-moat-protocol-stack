"""Black-box regression tests for the Moat security fixes.

These tests exercise the public ``moat`` API and ``tests.support`` only.  They
cover all five advisories (MOAT-2026-01 .. MOAT-2026-05) and are written so
that a partial fix which leaves one finding unfixed is caught.
"""

from __future__ import annotations

import os
import struct

import pytest

from moat import (
    FRAME_CRITICAL,
    FRAME_PONG,
    FRAME_STREAM,
    MAX_FRAMES,
    Connection,
    FlowControlError,
    MoatError,
    ProtocolError,
    SecurityError,
    StreamError,
    WouldBlock,
)
from moat.crypto import derive_directional_keys, derive_traffic_secret, seal, unseal
from tests.support import (
    CID,
    PSK,
    RawClient,
    body_of,
    establish,
    established_pair,
    frame,
    handshake_datagram,
    header_fields,
    make_pair,
    parse_server_hello,
    patch,
    ping_frame,
    pong_frame,
    repack,
    stream_frame,
)


def _raw_server_pair(**kwargs: object) -> tuple[Connection, RawClient]:
    """Return a server that completed a raw handshake, plus the raw client."""
    server = Connection("server", PSK, CID, **kwargs)  # type: ignore[arg-type]
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.receive(raw.finish(server_hello)) == []
    assert server.established is True
    return server, raw


# ------------------------------------------------------- MOAT-2026-01 handshake
def test_server_requires_verified_client_finished() -> None:
    """A forged CLIENT_FINISHED closes the server before it trusts any data."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.established is False
    forged = raw.finish(server_hello, override_mac=os.urandom(32))
    with pytest.raises(SecurityError) as excinfo:
        server.receive(forged)
    assert excinfo.value.code == "bad_mac"
    assert server.established is False
    assert server.closed is True
    assert server.error_code == "bad_mac"
    assert server.receive(raw.legacy(1, stream_frame(0, 0, b"late"))) == []


def test_handshake_mac_role_separation_blocks_reflection() -> None:
    """The server_mac value is never accepted as a client_mac."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    reflected = raw.finish(server_hello, override_mac=parse_server_hello(server_hello)["server_mac"])
    with pytest.raises(SecurityError) as excinfo:
        server.receive(reflected)
    assert excinfo.value.code == "bad_mac"
    assert server.established is False


def test_transcript_covers_connection_id_version_and_limits() -> None:
    """Tampering with any transcript field invalidates the peer's handshake MAC."""
    client, server = make_pair()
    server_hello = server.receive(client.start()[0])[0]
    tampered_version = patch(server_hello, 18, struct.pack(">H", 0))
    with pytest.raises(SecurityError) as excinfo:
        client.receive(tampered_version)
    assert excinfo.value.code in ("bad_mac", "bad_version")
    assert client.established is False
    assert client.closed is True

    client2, server2 = make_pair()
    hello = client2.start()[0]
    assert server2.receive(repack(hello, cid=b"othercid")) == []
    assert server2.state == "init"
    server_hello2 = server2.receive(hello)[0]
    assert server2.established is False
    tampered_limits = patch(server_hello2, 18 + 2 + 32, struct.pack(">I", 1 << 20))
    with pytest.raises(SecurityError) as excinfo2:
        client2.receive(tampered_limits)
    assert excinfo2.value.code == "bad_mac"
    assert client2.established is False


def test_version_negotiation_picks_highest_and_forbids_unsolicited_legacy() -> None:
    """The highest common version wins and legacy needs both endpoints' consent."""
    client, server = make_pair(
        client_kwargs={"allow_legacy": True},
        server_kwargs={"allow_legacy": True},
    )
    establish(client, server)
    assert client.negotiated_version == 1
    assert server.negotiated_version == 1
    datagram = client.send_stream(client.open_stream(), b"secret")[0]
    assert header_fields(datagram)["kind"] == 1

    raw = RawClient(version_min=0, version_max=1)
    strict = Connection("server", PSK, CID)
    strict_hello = strict.receive(raw.hello())[0]
    assert parse_server_hello(strict_hello)["selected_version"] == 1

    legacy_only = RawClient(version_min=0, version_max=0)
    strict2 = Connection("server", PSK, CID)
    with pytest.raises(SecurityError) as excinfo:
        strict2.receive(legacy_only.hello())
    assert excinfo.value.code == "no_common_version"


def test_handshake_state_machine_rejects_replays() -> None:
    """Replayed or out-of-order handshake messages are state violations."""
    client, server = make_pair()
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    client_finished = client.receive(server_hello)[0]
    assert server.receive(client_finished) == []
    with pytest.raises(SecurityError) as excinfo:
        server.receive(hello)
    assert excinfo.value.code == "bad_state"
    assert server.closed is True

    _client2, server2 = make_pair()
    raw = RawClient()
    hello2 = raw.hello()
    server_hello2 = server2.receive(hello2)[0]
    with pytest.raises(SecurityError) as excinfo2:
        server2.receive(hello2)
    assert excinfo2.value.code == "bad_state"

    _client3, server3 = make_pair()
    raw3 = RawClient()
    server_hello3 = server3.receive(raw3.hello())[0]
    finished3 = raw3.finish(server_hello3)
    assert server3.receive(finished3) == []
    with pytest.raises(SecurityError) as excinfo3:
        server3.receive(finished3)
    assert excinfo3.value.code == "bad_state"

    _client4, server4 = make_pair()
    raw4 = RawClient()
    server4_hello = server4.receive(raw4.hello())[0]
    finished4 = raw4.finish(server4_hello)
    assert server4.receive(finished4) == []
    with pytest.raises(SecurityError) as excinfo4:
        server4.receive(raw4.hello())
    assert excinfo4.value.code == "bad_state"


def test_hello_limits_are_strictly_validated() -> None:
    """Zero and oversized advertised limits are rejected with bad_limits."""
    for bad_kwargs in (
        {"max_data": 0},
        {"max_stream_data": 0},
        {"max_streams": 0},
        {"max_data": 1 << 20 | 1},
        {"max_streams": 65},
    ):
        server = Connection("server", PSK, CID)
        raw = RawClient(**bad_kwargs)
        with pytest.raises(SecurityError) as excinfo:
            server.receive(raw.hello())
        assert excinfo.value.code == "bad_limits"
        assert server.closed is True


# --------------------------------------------------- MOAT-2026-02 packet protection
def test_packet_header_is_authenticated_and_direction_separated() -> None:
    """Tampered headers, reflected packets and reused nonces are all defeated."""
    client, server = established_pair()
    ping = client.send_ping(7)[0]
    pn = header_fields(ping)["pn"]
    for bad in (
        repack(ping, cid=b"ZZZZZZZZ"),
        repack(ping, epoch=0),
        repack(ping, pn=pn + 3),
        repack(ping, flags=2),
        repack(ping, body=body_of(ping) + b"\x00"),
        body_of(ping) + b"\x00",
    ):
        assert server.receive(bad) == []
    assert len(server.receive(ping)) == 1
    assert client.receive(ping) == []
    assert header_fields(client.send_ping(8)[0])["pn"] == pn + 1

    secret = derive_traffic_secret(PSK, b"transcript")
    c2s_key, c2s_iv, s2c_key, s2c_iv = derive_directional_keys(secret)
    assert (c2s_key, c2s_iv) != (s2c_key, s2c_iv)
    header = struct.pack(">BB8sBIH", 1, 0, CID, 1, 5, 20)
    first = seal(c2s_key, c2s_iv, 5, header, b"aaaaaaaaaaaa"[:4])
    second = seal(c2s_key, c2s_iv, 6, header, b"aaaaaaaaaaaa"[:4])
    assert first != second
    assert unseal(s2c_key, s2c_iv, 5, header, first) is None
    assert unseal(c2s_key, c2s_iv, 6, header, first) is None


def test_replay_window_accepts_out_of_order_once() -> None:
    """The 64-packet window accepts new out-of-order packets and drops repeats."""
    server, raw = _raw_server_pair()
    assert len(server.receive(raw.protect(100, ping_frame(100)))) == 1
    assert len(server.receive(raw.protect(101, ping_frame(101)))) == 1
    assert server.receive(raw.protect(100, ping_frame(100))) == []
    assert server.receive(raw.protect(101, ping_frame(101))) == []
    assert len(server.receive(raw.protect(64, ping_frame(64)))) == 1
    assert server.receive(raw.protect(64, ping_frame(64))) == []
    assert server.receive(raw.protect(37, ping_frame(37))) == []
    assert len(server.receive(raw.protect(38, ping_frame(38)))) == 1
    assert len(server.receive(raw.protect(165, ping_frame(165)))) == 1
    assert server.receive(raw.protect(38, ping_frame(38))) == []
    assert server.receive(raw.protect(230, ping_frame(230))) == []
    assert len(server.receive(raw.protect(166, ping_frame(166)))) == 1


def test_unauthenticated_packet_cannot_poison_replay_window() -> None:
    """A forged high packet number never advances the replay state."""
    server, raw = _raw_server_pair()
    good = raw.protect(1, ping_frame(1))
    assert server.receive(repack(good, pn=100000)) == []
    assert server.receive(repack(good, pn=1, flags=1)) == []
    assert len(server.receive(good)) == 1
    assert len(server.receive(raw.protect(2, ping_frame(2)))) == 1
    assert server.receive(raw.protect(9000, ping_frame(9000))) == []
    assert len(server.receive(raw.protect(3, ping_frame(3)))) == 1


# ----------------------------------------------- MOAT-2026-03 streams and lifecycle
def test_stream_overlap_and_final_size_rules() -> None:
    """Conflicting overlaps fail, identical retransmits are idempotent."""
    server, raw = _raw_server_pair()
    assert server.receive(raw.protect(1, stream_frame(0, 0, b"abcdef"))) == []
    assert server.receive(raw.protect(2, stream_frame(0, 0, b"abcdef"))) == []
    assert server.receive(raw.protect(3, stream_frame(0, 2, b"cd"))) == []
    assert server.recv_stream(0) == b"abcdef"
    with pytest.raises(StreamError) as excinfo:
        server.receive(raw.protect(4, stream_frame(0, 4, b"XY")))
    assert excinfo.value.code == "stream_overlap"
    assert server.closed is True

    server2, raw2 = _raw_server_pair()
    assert server2.receive(raw2.protect(1, stream_frame(0, 0, b"abc", fin=True))) == []
    assert server2.receive(raw2.protect(2, stream_frame(0, 0, b"abc", fin=True))) == []
    with pytest.raises(StreamError) as excinfo2:
        server2.receive(raw2.protect(3, stream_frame(0, 1, b"b", fin=False), stream_frame(0, 3, b"d")))
    assert excinfo2.value.code == "stream_final_size"

    server3, raw3 = _raw_server_pair()
    conflicting_fin = raw3.protect(
        1,
        stream_frame(0, 0, b"abc", fin=True),
        stream_frame(0, 1, b"", fin=True),
    )
    with pytest.raises(StreamError) as excinfo3:
        server3.receive(conflicting_fin)
    assert excinfo3.value.code == "stream_final_size"


def test_stream_initiator_parity_and_stream_limits() -> None:
    """Peer parity and max_streams are enforced with implicit lower opening."""
    for stream_id in (1, 2, 3, 5):
        server, raw = _raw_server_pair(max_streams=2)
        with pytest.raises(StreamError) as excinfo:
            server.receive(raw.protect(1, stream_frame(stream_id, 0, b"x")))
        assert excinfo.value.code == "wrong_initiator"
        assert server.closed is True

    server2, raw2 = _raw_server_pair(max_streams=2)
    assert server2.receive(raw2.protect(1, stream_frame(4, 0, b"hi"))) == []
    assert server2.recv_stream(0) == b""
    assert server2.recv_stream(4) == b"hi"
    with pytest.raises(StreamError) as excinfo2:
        server2.recv_stream(8)
    assert excinfo2.value.code in ("unknown_stream", "stream_limit")

    server3, raw3 = _raw_server_pair(max_streams=2)
    with pytest.raises(StreamError) as excinfo3:
        server3.receive(raw3.protect(1, stream_frame(8, 0, b"too-high")))
    assert excinfo3.value.code == "stream_limit"


# -------------------------------------------------------- MOAT-2026-04 flow control
def test_sender_respects_peer_credit_and_zero_length_fin() -> None:
    """Both credits block with WouldBlock; a zero-length FIN at the limit is allowed."""
    client, server = make_pair(
        server_kwargs={"max_stream_data": 10, "max_data": 16, "max_streams": 2},
    )
    establish(client, server)
    first = client.open_stream()
    assert len(client.send_stream(first, b"a" * 10)) == 1
    before_pn = header_fields(client.send_ping(1)[0])["pn"]
    with pytest.raises(WouldBlock):
        client.send_stream(first, b"b")
    assert header_fields(client.send_ping(2)[0])["pn"] == before_pn + 1
    assert client.send_stream(first, b"", fin=True) is not None

    second = client.open_stream()
    with pytest.raises(WouldBlock):
        client.send_stream(second, b"c" * 7)
    assert len(client.send_stream(second, b"c" * 6)) == 1
    with pytest.raises(StreamError) as excinfo:
        client.open_stream()
    assert excinfo.value.code == "stream_limit"


def test_receiver_enforces_stream_and_connection_credit() -> None:
    """Receivers reject overruns on unique bytes only."""
    server, raw = _raw_server_pair(max_stream_data=8, max_data=12, max_streams=4)
    assert server.receive(raw.protect(1, stream_frame(0, 0, b"12345678"))) == []
    assert server.receive(raw.protect(2, stream_frame(0, 0, b"12345678"))) == []
    assert server.receive(raw.protect(3, stream_frame(0, 4, b"5678"))) == []
    with pytest.raises(FlowControlError) as excinfo:
        server.receive(raw.protect(4, stream_frame(0, 8, b"9")))
    assert excinfo.value.code == "stream_data_limit"

    server2, raw2 = _raw_server_pair(max_stream_data=64, max_data=12, max_streams=4)
    assert server2.receive(raw2.protect(1, stream_frame(0, 0, b"a" * 10))) == []
    assert server2.receive(raw2.protect(2, stream_frame(0, 0, b"a" * 10))) == []
    assert server2.receive(raw2.protect(3, stream_frame(0, 6, b"aaaa"))) == []
    assert server2.recv_stream(0) == b"a" * 10
    assert server2.recv_stream(0) == b""
    with pytest.raises(FlowControlError) as excinfo2:
        server2.receive(raw2.protect(4, stream_frame(4, 0, b"b" * 3)))
    assert excinfo2.value.code == "connection_data_limit"
    assert server2.closed is True


# ------------------------------------------------------ MOAT-2026-05 wire hardening
def test_wire_parsing_is_canonical_and_strict() -> None:
    """Trailing bytes, bad headers, empty bodies and malformed frames are handled."""
    server, raw = _raw_server_pair()
    good = raw.protect(1, ping_frame(1))
    assert server.receive(good + b"\x00") == []
    assert server.receive(good[:-1]) == []
    assert server.receive(b"\x00" * 10) == []
    assert server.receive(repack(good, kind=7)) == []
    assert server.receive(repack(good, body_len=len(body_of(good)) + 1)) == []
    assert len(server.receive(good)) == 1

    server2, raw2 = _raw_server_pair()
    with pytest.raises(ProtocolError) as excinfo:
        server2.receive(raw2.protect(1))
    assert excinfo.value.code == "empty_packet"
    assert server2.closed is True

    cases = [
        (frame(FRAME_STREAM, 0, b"\x00" * 4), "malformed_frames"),
        (frame(FRAME_STREAM, 0x02, struct.pack(">II", 0, 0) + b"x"), "malformed_frames"),
        (frame(FRAME_PONG, 0, b"\x00\x00"), "malformed_frames"),
        (frame(FRAME_PONG, 0x01, b"\x00\x00\x00\x01"), "malformed_frames"),
        (ping_frame(1) + b"\x00\x00", "malformed_frames"),
        (frame(99, FRAME_CRITICAL, b"x"), "unknown_critical_frame"),
    ]
    for index, (payload, code) in enumerate(cases):
        server3, raw3 = _raw_server_pair()
        with pytest.raises(ProtocolError) as excinfo3:
            server3.receive(raw3.protect(index + 1, payload))
        assert excinfo3.value.code == code

    server4, raw4 = _raw_server_pair()
    too_many = b"".join(ping_frame(token) for token in range(MAX_FRAMES + 1))
    with pytest.raises(ProtocolError) as excinfo4:
        server4.receive(raw4.protect(1, too_many))
    assert excinfo4.value.code == "too_many_frames"


def test_unknown_non_critical_frames_are_skipped() -> None:
    """Unknown non-critical frames are ignored while valid frames still apply."""
    server, raw = _raw_server_pair()
    datagram = raw.protect(
        1,
        frame(77, 0, b"extension"),
        stream_frame(0, 0, b"payload", fin=True),
        frame(78, 0, b""),
    )
    assert server.receive(datagram) == []
    assert server.recv_stream(0) == b"payload"
    assert server.stream_finished(0) is True


def test_handshake_packets_with_bad_shape_are_discarded() -> None:
    """Malformed handshake packets are dropped silently with no state change."""
    server = Connection("server", PSK, CID)
    assert server.receive(handshake_datagram(CID, 1, b"\x00" * 10)) == []
    assert server.state == "init"
    assert server.established is False
    inverted = struct.pack(">HH32sIIH", 1, 0, b"\x2a" * 32, 1024, 1024, 4)
    assert server.receive(handshake_datagram(CID, 1, inverted)) == []
    assert server.state == "init"
    assert server.receive(handshake_datagram(CID, 9, b"\x00" * 46)) == []
    assert server.state == "init"
    assert server.receive(repack(handshake_datagram(CID, 1, inverted), epoch=1)) == []
    assert server.state == "init"
    with pytest.raises(MoatError):
        server.start()


def test_application_packet_before_establishment_is_discarded() -> None:
    """Application packets are silent before the handshake completes."""
    server = Connection("server", PSK, CID)
    raw = RawClient()
    server_hello = server.receive(raw.hello())[0]
    assert server.established is False
    legacy = raw.legacy(1, stream_frame(0, 0, b"early", fin=True))
    assert server.receive(legacy) == []
    assert server.established is False
    assert server.state == "handshaking"
    with pytest.raises(MoatError):
        server.recv_stream(0)
    assert server.receive(raw.finish(server_hello)) == []
    assert server.established is True
    with pytest.raises(StreamError) as excinfo:
        server.recv_stream(0)
    assert excinfo.value.code == "unknown_stream"
    assert server.stream_finished(0) is False


def test_ping_and_pong_behaviour_after_fix() -> None:
    """PING is answered once with the same token and PONG never triggers a reply."""
    client, server = established_pair()
    ping = client.send_ping(0xABCDEF01)[0]
    replies = server.receive(ping)
    assert len(replies) == 1
    assert server.receive(ping) == []
    assert client.receive(replies[0]) == []
    assert client.last_pong == 0xABCDEF01
    assert client.receive(replies[0]) == []
    assert client.last_pong == 0xABCDEF01


def test_legacy_connection_rejects_protected_packets() -> None:
    """A negotiated legacy connection discards protected application packets."""
    raw = RawClient(version_min=0, version_max=0)
    server = Connection("server", PSK, CID, allow_legacy=True)
    server_hello = server.receive(raw.hello())[0]
    assert server.receive(raw.finish(server_hello)) == []
    assert server.negotiated_version == 0
    frames = stream_frame(0, 0, b"legacy-data", fin=True)
    protected = raw.protect(1, frames)
    assert server.receive(protected) == []
    assert server.closed is False
    with pytest.raises(StreamError) as excinfo:
        server.recv_stream(0)
    assert excinfo.value.code == "unknown_stream"
    assert server.receive(raw.legacy(2, frames)) == []
    assert server.recv_stream(0) == b"legacy-data"
    client, server2 = make_pair(
        client_kwargs={"allow_legacy": True, "versions": (0,)},
        server_kwargs={"allow_legacy": True},
    )
    establish(client, server2)
    assert client.negotiated_version == 0
    assert server2.negotiated_version == 0
    assert client.receive(raw.protect(5, pong_frame(3))) == []
