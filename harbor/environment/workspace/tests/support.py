"""Shared test support for the Moat exercise (protected file).

This module contains two things:

* small helpers that drive a pair of :class:`moat.Connection` objects, and
* :class:`RawClient`, a raw implementation of the *specified* Moat handshake
  and packet-protection rules.  Tests use ``RawClient`` to craft handshake
  messages and authenticated packets that a well-behaved ``Connection`` would
  never emit (replays, conflicting stream ranges, malformed frames, ...).

``RawClient`` follows ``docs/SPEC.md`` directly; it deliberately does not use
``moat.Connection`` or ``moat.handshake`` so that it stays independent of the
implementation under test.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any

from moat import Connection
from moat.crypto import derive_directional_keys, derive_traffic_secret, seal

PSK = bytes(range(32))
CID = b"moatcid1"

HEADER_SIZE = 17
KIND_HANDSHAKE = 0
KIND_PROTECTED = 1
KIND_LEGACY = 2
EPOCH_APPLICATION = 1

MSG_CLIENT_HELLO = 1
MSG_SERVER_HELLO = 2
MSG_CLIENT_FINISHED = 3

FRAME_STREAM = 1
FRAME_PING = 2
FRAME_PONG = 3
FRAME_FIN = 0x01
FRAME_CRITICAL = 0x80

CH_STRUCT = struct.Struct(">HH32sIIH")
SH_FIELDS_STRUCT = struct.Struct(">H32sIIH")
SH_STRUCT = struct.Struct(">H32sIIH32s")
HEADER_STRUCT = struct.Struct(">BB8sBIH")

# Byte offsets inside the raw CLIENT_HELLO / SERVER_HELLO datagrams.
CH_MAX_STREAMS_OFFSET = HEADER_SIZE + 1 + 44
SH_SELECTED_VERSION_OFFSET = HEADER_SIZE + 1
SH_MAX_DATA_OFFSET = HEADER_SIZE + 1 + 2 + 32
SH_MAX_STREAM_DATA_OFFSET = HEADER_SIZE + 1 + 2 + 32 + 4
SH_MAX_STREAMS_OFFSET = HEADER_SIZE + 1 + 2 + 32 + 8
SH_MAC_OFFSET = HEADER_SIZE + 1 + 44


# ---------------------------------------------------------------- raw helpers
def client_hello_payload(
    version_min: int,
    version_max: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode a SPEC CLIENT_HELLO payload."""
    return CH_STRUCT.pack(version_min, version_max, nonce, max_data, max_stream_data, max_streams)


def server_hello_fields(
    selected_version: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode the SPEC SERVER_HELLO fields (without the server MAC)."""
    return SH_FIELDS_STRUCT.pack(selected_version, nonce, max_data, max_stream_data, max_streams)


def server_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes) -> bytes:
    """Compute the SPEC server_finished MAC."""
    message = b"moat/1 server finished" + b"moat/1 transcript" + cid + ch_payload + sh_fields
    return hmac.new(psk, message, hashlib.sha256).digest()


def client_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes, smac: bytes) -> bytes:
    """Compute the SPEC client_finished MAC."""
    prefix = b"moat/1 transcript" + cid + ch_payload + sh_fields + smac
    return hmac.new(psk, b"moat/1 client finished" + prefix, hashlib.sha256).digest()


def full_transcript(cid: bytes, ch_payload: bytes, sh_fields: bytes, smac: bytes, cmac: bytes) -> bytes:
    """Build the SPEC full handshake transcript."""
    return b"moat/1 transcript" + cid + ch_payload + sh_fields + smac + cmac


def frame(frame_type: int, flags: int = 0, payload: bytes = b"") -> bytes:
    """Encode one raw frame."""
    return struct.pack(">BBH", frame_type, flags, len(payload)) + payload


def stream_frame(stream_id: int, offset: int, data: bytes, fin: bool = False) -> bytes:
    """Encode a raw STREAM frame."""
    return frame(FRAME_STREAM, FRAME_FIN if fin else 0, struct.pack(">II", stream_id, offset) + data)


def ping_frame(token: int) -> bytes:
    """Encode a raw PING frame."""
    return frame(FRAME_PING, 0, struct.pack(">I", token))


def pong_frame(token: int) -> bytes:
    """Encode a raw PONG frame."""
    return frame(FRAME_PONG, 0, struct.pack(">I", token))


def handshake_datagram(cid: bytes, msg_type: int, payload: bytes) -> bytes:
    """Encode a handshake packet carrying ``msg_type`` and ``payload``."""
    body = bytes([msg_type]) + payload
    return HEADER_STRUCT.pack(KIND_HANDSHAKE, 0, cid, 0, 0, len(body)) + body


def header_fields(datagram: bytes) -> dict[str, Any]:
    """Decode the raw packet header into a dict."""
    kind, flags, cid, epoch, pn, body_len = HEADER_STRUCT.unpack_from(datagram, 0)
    return {"kind": kind, "flags": flags, "cid": cid, "epoch": epoch, "pn": pn, "body_len": body_len}


def body_of(datagram: bytes) -> bytes:
    """Return the bytes following the raw packet header."""
    return datagram[HEADER_SIZE:]


def patch(datagram: bytes, offset: int, data: bytes) -> bytes:
    """Replace ``len(data)`` bytes of ``datagram`` at ``offset``."""
    return datagram[:offset] + data + datagram[offset + len(data):]


def repack(
    datagram: bytes,
    *,
    kind: int | None = None,
    flags: int | None = None,
    cid: bytes | None = None,
    epoch: int | None = None,
    pn: int | None = None,
    body: bytes | None = None,
    body_len: int | None = None,
) -> bytes:
    """Rebuild a datagram with selected header fields and/or body replaced."""
    fields = header_fields(datagram)
    new_body = body if body is not None else body_of(datagram)
    new_len = body_len if body_len is not None else fields["body_len"]
    header = HEADER_STRUCT.pack(
        fields["kind"] if kind is None else kind,
        fields["flags"] if flags is None else flags,
        fields["cid"] if cid is None else cid,
        fields["epoch"] if epoch is None else epoch,
        fields["pn"] if pn is None else pn,
        new_len,
    )
    return header + new_body


def parse_server_hello(datagram: bytes) -> dict[str, Any]:
    """Parse a raw SERVER_HELLO datagram (header + message)."""
    fields = header_fields(datagram)
    body = body_of(datagram)
    if fields["kind"] != KIND_HANDSHAKE or body[:1] != bytes([MSG_SERVER_HELLO]):
        raise AssertionError("datagram is not a SERVER_HELLO packet")
    payload = body[1:]
    if len(payload) != SH_STRUCT.size:
        raise AssertionError("SERVER_HELLO payload has an unexpected length")
    selected, nonce, max_data, max_stream_data, max_streams, smac = SH_STRUCT.unpack(payload)
    return {
        "selected_version": selected,
        "nonce": nonce,
        "max_data": max_data,
        "max_stream_data": max_stream_data,
        "max_streams": max_streams,
        "server_mac": smac,
        "fields": payload[:44],
        "body": payload,
    }


def build_server_hello(cid: bytes, *, selected_version: int, nonce: bytes, max_data: int,
                       max_stream_data: int, max_streams: int, server_mac_value: bytes) -> bytes:
    """Build a raw SERVER_HELLO datagram from explicit fields."""
    payload = SH_STRUCT.pack(selected_version, nonce, max_data, max_stream_data, max_streams, server_mac_value)
    return handshake_datagram(cid, MSG_SERVER_HELLO, payload)


def parse_pong(datagram: bytes) -> int:
    """Extract the token from a PONG datagram (protected or legacy packet)."""
    body = body_of(datagram)
    offset = len(body) - 20 if len(body) >= 24 else len(body) - 4
    token = struct.unpack_from(">I", body, offset)[0]
    return token


# --------------------------------------------------------------- raw client
class RawClient:
    """A raw Moat client that speaks the wire protocol directly."""

    def __init__(
        self,
        *,
        psk: bytes = PSK,
        cid: bytes = CID,
        version_min: int = 1,
        version_max: int = 1,
        max_data: int = 65536,
        max_stream_data: int = 16384,
        max_streams: int = 8,
        nonce: bytes | None = None,
    ) -> None:
        """Configure a raw peer with the advertised versions and receive limits."""
        self.psk = psk
        self.cid = cid
        self.version_min = version_min
        self.version_max = version_max
        self.limits = (max_data, max_stream_data, max_streams)
        self.nonce = bytes(nonce) if nonce is not None else bytes([0x5A]) * 32
        self.ch_payload = b""
        self.sh_fields = b""
        self.server_mac = b""
        self.client_mac = b""
        self.transcript = b""
        self.c2s_key = b""
        self.c2s_iv = b""
        self.ready = False

    def hello(self) -> bytes:
        """Return a CLIENT_HELLO datagram."""
        self.ch_payload = client_hello_payload(self.version_min, self.version_max, self.nonce, *self.limits)
        return handshake_datagram(self.cid, MSG_CLIENT_HELLO, self.ch_payload)

    def finish(self, server_hello: bytes, *, override_mac: bytes | None = None) -> bytes:
        """Parse ``server_hello`` and return a CLIENT_FINISHED datagram.

        ``override_mac`` sends an attacker-chosen ``client_mac`` value; the
        traffic keys are then derived from that transcript so the peer still
        accepts the raw client's later packets if its own checks are weak.
        """
        parsed = parse_server_hello(server_hello)
        self.sh_fields = parsed["fields"]
        self.server_mac = parsed["server_mac"]
        computed = client_mac(self.psk, self.cid, self.ch_payload, self.sh_fields, self.server_mac)
        self.client_mac = computed if override_mac is None else bytes(override_mac)
        self.transcript = full_transcript(self.cid, self.ch_payload, self.sh_fields, self.server_mac, self.client_mac)
        secret = derive_traffic_secret(self.psk, self.transcript)
        self.c2s_key, self.c2s_iv, _, _ = derive_directional_keys(secret)
        self.ready = True
        return handshake_datagram(self.cid, MSG_CLIENT_FINISHED, self.client_mac)

    def handshake(self, msg_type: int, payload: bytes) -> bytes:
        """Return an arbitrary handshake datagram."""
        return handshake_datagram(self.cid, msg_type, payload)

    def protect(self, pn: int, *frames: bytes) -> bytes:
        """Seal raw frames with the client-to-server key and return a datagram."""
        if not self.ready:
            raise AssertionError("RawClient.finish() must run before protect()")
        plaintext = b"".join(frames)
        header = HEADER_STRUCT.pack(KIND_PROTECTED, 0, self.cid, EPOCH_APPLICATION, pn, len(plaintext) + 16)
        return header + seal(self.c2s_key, self.c2s_iv, pn, header, plaintext)

    def legacy(self, pn: int, *frames: bytes) -> bytes:
        """Return a plaintext legacy packet carrying raw frames."""
        plaintext = b"".join(frames)
        return HEADER_STRUCT.pack(KIND_LEGACY, 0, self.cid, EPOCH_APPLICATION, pn, len(plaintext)) + plaintext


# -------------------------------------------------------------- pair helpers
def make_pair(
    client_kwargs: dict[str, Any] | None = None,
    server_kwargs: dict[str, Any] | None = None,
) -> tuple[Connection, Connection]:
    """Create a client/server :class:`Connection` pair sharing ``PSK`` and ``CID``."""
    client = Connection("client", PSK, CID, **(client_kwargs or {}))
    server = Connection("server", PSK, CID, **(server_kwargs or {}))
    return client, server


def establish(client: Connection, server: Connection) -> tuple[bytes, bytes, bytes]:
    """Drive a complete client/server handshake and return its three datagrams."""
    first = client.start()
    assert len(first) == 1, "CLIENT_HELLO must be exactly one datagram"
    hello = first[0]
    reply = server.receive(hello)
    assert len(reply) == 1, "SERVER_HELLO must be exactly one datagram"
    server_hello = reply[0]
    reply2 = client.receive(server_hello)
    assert len(reply2) == 1, "CLIENT_FINISHED must be exactly one datagram"
    client_finished = reply2[0]
    assert server.receive(client_finished) == []
    return hello, server_hello, client_finished


def established_pair(
    client_kwargs: dict[str, Any] | None = None,
    server_kwargs: dict[str, Any] | None = None,
) -> tuple[Connection, Connection]:
    """Return a client/server pair with the handshake already completed."""
    client, server = make_pair(client_kwargs, server_kwargs)
    establish(client, server)
    return client, server
