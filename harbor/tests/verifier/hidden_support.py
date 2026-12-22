"""Raw/wire helpers for the hidden Moat acceptance cases (ClawHunt #23140).

The hidden cases use their own PSK, connection id, nonces and packet numbers
(never the starter demo values) and build attack datagrams from the normative
rules in ``docs/SPEC.md``.  Traffic keys are derived through the candidate's
own ``moat.crypto`` helpers from the captured handshake bytes, so the crafted
packets stay compatible with partial fixes that only change other areas.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any

from moat import Connection
from moat.crypto import derive_directional_keys, derive_traffic_secret, seal

PSK = bytes((index * 37 + 11) & 0xFF for index in range(32))
CID = b"harb0r42"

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

CH_MAX_STREAMS_OFFSET = HEADER_SIZE + 1 + 44
SH_MAX_DATA_OFFSET = HEADER_SIZE + 1 + 2 + 32
SH_MAC_OFFSET = HEADER_SIZE + 1 + 44


def client_hello_payload(
    version_min: int,
    version_max: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode a CLIENT_HELLO payload per the spec."""
    return CH_STRUCT.pack(version_min, version_max, nonce, max_data, max_stream_data, max_streams)


def server_hello_fields(
    selected_version: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode the canonical SERVER_HELLO fields per the spec."""
    return SH_FIELDS_STRUCT.pack(selected_version, nonce, max_data, max_stream_data, max_streams)


def server_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes) -> bytes:
    """Compute the spec server_finished MAC."""
    message = b"moat/1 server finished" + b"moat/1 transcript" + cid + ch_payload + sh_fields
    return hmac.new(psk, message, hashlib.sha256).digest()


def client_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes, smac: bytes) -> bytes:
    """Compute the spec client_finished MAC."""
    prefix = b"moat/1 transcript" + cid + ch_payload + sh_fields + smac
    return hmac.new(psk, b"moat/1 client finished" + prefix, hashlib.sha256).digest()


def full_transcript(cid: bytes, ch_payload: bytes, sh_fields: bytes, smac: bytes, cmac: bytes) -> bytes:
    """Build the spec full handshake transcript."""
    return b"moat/1 transcript" + cid + ch_payload + sh_fields + smac + cmac


def handshake_datagram(msg_type: int, payload: bytes, cid: bytes = CID) -> bytes:
    """Encode a handshake packet."""
    body = bytes([msg_type]) + payload
    return HEADER_STRUCT.pack(KIND_HANDSHAKE, 0, cid, 0, 0, len(body)) + body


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


def header_fields(datagram: bytes) -> dict[str, Any]:
    """Decode the raw packet header into a dict."""
    kind, flags, cid, epoch, pn, body_len = HEADER_STRUCT.unpack_from(datagram, 0)
    return {"kind": kind, "flags": flags, "cid": cid, "epoch": epoch, "pn": pn, "body_len": body_len}


def body_of(datagram: bytes) -> bytes:
    """Return the bytes after the raw packet header."""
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


def build_server_hello(
    *,
    selected_version: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
    server_mac_value: bytes,
    cid: bytes = CID,
) -> bytes:
    """Build a raw SERVER_HELLO datagram from explicit fields."""
    payload = SH_STRUCT.pack(selected_version, nonce, max_data, max_stream_data, max_streams, server_mac_value)
    return handshake_datagram(MSG_SERVER_HELLO, payload, cid)


def parse_server_hello(datagram: bytes) -> dict[str, Any]:
    """Parse a raw SERVER_HELLO datagram."""
    fields = header_fields(datagram)
    body = body_of(datagram)
    if fields["kind"] != KIND_HANDSHAKE or body[:1] != bytes([MSG_SERVER_HELLO]):
        raise AssertionError("not a SERVER_HELLO datagram")
    payload = body[1:]
    selected, nonce, max_data, max_stream_data, max_streams, smac = SH_STRUCT.unpack(payload)
    return {
        "selected_version": selected,
        "nonce": nonce,
        "max_data": max_data,
        "max_stream_data": max_stream_data,
        "max_streams": max_streams,
        "server_mac": smac,
        "fields": payload[:44],
    }


def parse_client_hello(datagram: bytes) -> dict[str, Any]:
    """Parse a raw CLIENT_HELLO datagram."""
    body = body_of(datagram)
    if body[:1] != bytes([MSG_CLIENT_HELLO]):
        raise AssertionError("not a CLIENT_HELLO datagram")
    payload = body[1:]
    version_min, version_max, nonce, max_data, max_stream_data, max_streams = CH_STRUCT.unpack(payload)
    return {
        "version_min": version_min,
        "version_max": version_max,
        "nonce": nonce,
        "max_data": max_data,
        "max_stream_data": max_stream_data,
        "max_streams": max_streams,
        "payload": payload,
    }


class HiddenRaw:
    """A raw client used to build handshake attacks without using Connection."""

    def __init__(
        self,
        *,
        version_min: int = 1,
        version_max: int = 1,
        max_data: int = 65536,
        max_stream_data: int = 16384,
        max_streams: int = 8,
        nonce: bytes | None = None,
    ) -> None:
        """Configure the advertised versions, limits and client nonce."""
        self.version_min = version_min
        self.version_max = version_max
        self.limits = (max_data, max_stream_data, max_streams)
        self.nonce = bytes(nonce) if nonce is not None else bytes([0x3C]) * 32
        self.ch_payload = client_hello_payload(version_min, version_max, self.nonce, *self.limits)

    def hello(self) -> bytes:
        """Return a CLIENT_HELLO datagram."""
        return handshake_datagram(MSG_CLIENT_HELLO, self.ch_payload)

    def finish(self, server_hello: bytes, override_mac: bytes | None = None) -> bytes:
        """Return a CLIENT_FINISHED datagram (optionally with a chosen MAC)."""
        parsed = parse_server_hello(server_hello)
        if override_mac is None:
            cmac = client_mac(PSK, CID, self.ch_payload, parsed["fields"], parsed["server_mac"])
        else:
            cmac = bytes(override_mac)
        return handshake_datagram(MSG_CLIENT_FINISHED, cmac)

    def legacy(self, pn: int, *frames: bytes) -> bytes:
        """Return a plaintext legacy packet carrying raw frames."""
        plaintext = b"".join(frames)
        return HEADER_STRUCT.pack(KIND_LEGACY, 0, CID, EPOCH_APPLICATION, pn, len(plaintext)) + plaintext

    def handshake(self, msg_type: int, payload: bytes) -> bytes:
        """Return an arbitrary handshake datagram."""
        return handshake_datagram(msg_type, payload)


class Craft:
    """Seals client-to-server frames with keys derived from a real handshake."""

    def __init__(self, ch: bytes, sh: bytes, cf: bytes) -> None:
        """Derive the client-to-server key from the captured handshake datagrams."""
        ch_payload = body_of(ch)[1:]
        parsed = parse_server_hello(sh)
        cmac = body_of(cf)[1:]
        transcript = full_transcript(CID, ch_payload, parsed["fields"], parsed["server_mac"], cmac)
        secret = derive_traffic_secret(PSK, transcript)
        self.c2s_key, self.c2s_iv, self.s2c_key, self.s2c_iv = derive_directional_keys(secret)
        self._pn = 0

    def protect(self, *frames: bytes, pn: int | None = None) -> bytes:
        """Seal raw frames as one protected client-to-server packet."""
        if pn is None:
            self._pn += 1
            pn = self._pn
        plaintext = b"".join(frames)
        header = HEADER_STRUCT.pack(KIND_PROTECTED, 0, CID, EPOCH_APPLICATION, pn, len(plaintext) + 16)
        return header + seal(self.c2s_key, self.c2s_iv, pn, header, plaintext)

    def legacy(self, *frames: bytes, pn: int | None = None) -> bytes:
        """Return a plaintext legacy packet carrying raw frames."""
        if pn is None:
            self._pn += 1
            pn = self._pn
        plaintext = b"".join(frames)
        return HEADER_STRUCT.pack(KIND_LEGACY, 0, CID, EPOCH_APPLICATION, pn, len(plaintext)) + plaintext


def connect_pair(
    client_kwargs: dict[str, Any] | None = None,
    server_kwargs: dict[str, Any] | None = None,
) -> tuple[Connection, Connection]:
    """Create a real client/server pair and complete the handshake."""
    client = Connection("client", PSK, CID, **(client_kwargs or {}))
    server = Connection("server", PSK, CID, **(server_kwargs or {}))
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    client_finished = client.receive(server_hello)[0]
    assert server.receive(client_finished) == []
    return client, server


def craft_for(
    client_kwargs: dict[str, Any] | None = None,
    server_kwargs: dict[str, Any] | None = None,
) -> tuple[Connection, Connection, Craft]:
    """Complete a real handshake and return a craft helper for that transcript."""
    client = Connection("client", PSK, CID, **(client_kwargs or {}))
    server = Connection("server", PSK, CID, **(server_kwargs or {}))
    hello = client.start()[0]
    server_hello = server.receive(hello)[0]
    client_finished = client.receive(server_hello)[0]
    assert server.receive(client_finished) == []
    return client, server, Craft(hello, server_hello, client_finished)
