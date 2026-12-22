"""Handshake messages, transcript binding and version negotiation for Moat.

Both peers share a 32-byte pre-shared key (PSK).  The handshake is::

    C -> S  CLIENT_HELLO    versions, nonce, receive limits
    S -> C  SERVER_HELLO    selected version, nonce, receive limits, server_mac
    C -> S  CLIENT_FINISHED client_mac

``server_mac`` and ``client_mac`` are HMAC-SHA256 values keyed by the PSK and
bound to the full canonical transcript (connection id, both hello payloads and
the server MAC).  They use distinct role labels, so a value produced for one
role can never be replayed as the other.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from .errors import ProtocolError, SecurityError

PROTOCOL_VERSION = 1
LEGACY_VERSION = 0

MSG_CLIENT_HELLO = 1
MSG_SERVER_HELLO = 2
MSG_CLIENT_FINISHED = 3

MAX_DATA_LIMIT = 1 << 20
MAX_STREAM_DATA_LIMIT = 1 << 20
MAX_STREAMS_LIMIT = 64
NONCE_SIZE = 32
MAC_SIZE = 32

CH_STRUCT = struct.Struct(">HH32sIIH")
SH_FIELDS_STRUCT = struct.Struct(">H32sIIH")
SH_STRUCT = struct.Struct(">H32sIIH32s")

TRANSCRIPT_LABEL = b"moat/1 transcript"
SERVER_FINISHED_LABEL = b"moat/1 server finished"
CLIENT_FINISHED_LABEL = b"moat/1 client finished"


@dataclass(frozen=True)
class ClientHello:
    """A decoded CLIENT_HELLO payload."""

    version_min: int
    version_max: int
    nonce: bytes
    max_data: int
    max_stream_data: int
    max_streams: int


@dataclass(frozen=True)
class ServerHello:
    """A decoded SERVER_HELLO payload."""

    selected_version: int
    nonce: bytes
    max_data: int
    max_stream_data: int
    max_streams: int
    server_mac: bytes

    def fields(self) -> bytes:
        """Return the 44 canonical SERVER_HELLO field bytes covered by the transcript."""
        return SH_FIELDS_STRUCT.pack(
            self.selected_version,
            self.nonce,
            self.max_data,
            self.max_stream_data,
            self.max_streams,
        )


def client_hello_payload(
    version_min: int,
    version_max: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode a CLIENT_HELLO payload (46 bytes)."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError("nonce must be 32 bytes")
    return CH_STRUCT.pack(version_min, version_max, nonce, max_data, max_stream_data, max_streams)


def parse_client_hello(payload: bytes) -> ClientHello:
    """Decode a CLIENT_HELLO payload; raise ProtocolError when malformed."""
    if len(payload) != CH_STRUCT.size:
        raise ProtocolError("bad_handshake", "CLIENT_HELLO payload has the wrong length")
    version_min, version_max, nonce, max_data, max_stream_data, max_streams = CH_STRUCT.unpack(payload)
    if version_min > version_max:
        raise ProtocolError("bad_handshake", "version range is inverted")
    return ClientHello(version_min, version_max, nonce, max_data, max_stream_data, max_streams)


def server_hello_fields(
    selected_version: int,
    nonce: bytes,
    max_data: int,
    max_stream_data: int,
    max_streams: int,
) -> bytes:
    """Encode the 44 canonical SERVER_HELLO field bytes (without ``server_mac``)."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError("nonce must be 32 bytes")
    return SH_FIELDS_STRUCT.pack(selected_version, nonce, max_data, max_stream_data, max_streams)


def parse_server_hello(payload: bytes) -> ServerHello:
    """Decode a SERVER_HELLO payload; raise ProtocolError when malformed."""
    if len(payload) != SH_STRUCT.size:
        raise ProtocolError("bad_handshake", "SERVER_HELLO payload has the wrong length")
    selected, nonce, max_data, max_stream_data, max_streams, mac = SH_STRUCT.unpack(payload)
    return ServerHello(selected, nonce, max_data, max_stream_data, max_streams, mac)


def validate_limits(max_data: int, max_stream_data: int, max_streams: int) -> None:
    """Reject zero or oversized flow-control limits advertised by the peer."""
    if not 1 <= max_data <= MAX_DATA_LIMIT:
        raise SecurityError("bad_limits", f"max_data {max_data} is out of range")
    if not 1 <= max_stream_data <= MAX_STREAM_DATA_LIMIT:
        raise SecurityError("bad_limits", f"max_stream_data {max_stream_data} is out of range")
    if not 1 <= max_streams <= MAX_STREAMS_LIMIT:
        raise SecurityError("bad_limits", f"max_streams {max_streams} is out of range")


def select_version(version_min: int, version_max: int, server_versions: tuple[int, ...]) -> int | None:
    """Return the highest protocol version supported by both peers, or ``None``."""
    common = [version for version in server_versions if version_min <= version <= version_max]
    return max(common) if common else None


def transcript_prefix(cid: bytes, ch_payload: bytes, sh_fields: bytes) -> bytes:
    """Return the transcript prefix known before ``server_mac`` is chosen."""
    return TRANSCRIPT_LABEL + cid + ch_payload + sh_fields


def server_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes) -> bytes:
    """Compute the role-separated ``server_mac`` over the handshake prefix."""
    message = SERVER_FINISHED_LABEL + transcript_prefix(cid, ch_payload, sh_fields)
    return hmac.new(psk, message, hashlib.sha256).digest()


def client_mac(psk: bytes, cid: bytes, ch_payload: bytes, sh_fields: bytes, server_mac_value: bytes) -> bytes:
    """Compute the role-separated ``client_mac`` over the transcript including ``server_mac``."""
    message = CLIENT_FINISHED_LABEL + transcript_prefix(cid, ch_payload, sh_fields) + server_mac_value
    return hmac.new(psk, message, hashlib.sha256).digest()


def full_transcript(
    cid: bytes,
    ch_payload: bytes,
    sh_fields: bytes,
    server_mac_value: bytes,
    client_mac_value: bytes,
) -> bytes:
    """Return the complete canonical transcript used for traffic key derivation."""
    return transcript_prefix(cid, ch_payload, sh_fields) + server_mac_value + client_mac_value
