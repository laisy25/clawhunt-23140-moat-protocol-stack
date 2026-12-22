"""Wire format for Moat packets and frames.

Packet header (17 bytes, big-endian)::

    kind u8 | flags u8 | cid 8s | epoch u8 | pn u32 | body_len u16

Frame header (4 bytes) followed by ``length`` payload bytes::

    type u8 | flags u8 | length u16 | payload
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .errors import ProtocolError

KIND_HANDSHAKE = 0
KIND_PROTECTED = 1
KIND_LEGACY = 2

EPOCH_HANDSHAKE = 0
EPOCH_APPLICATION = 1

HEADER_SIZE = 17
MAX_DATAGRAM_SIZE = 1200
MAX_FRAMES = 32
MAX_STREAM_CHUNK = 1024

FRAME_STREAM = 1
FRAME_PING = 2
FRAME_PONG = 3

FRAME_FIN = 0x01
FRAME_CRITICAL = 0x80

_HEADER = struct.Struct(">BB8sBIH")
_FRAME_HEADER = struct.Struct(">BBH")
_FRAME_HEADER_SIZE = _FRAME_HEADER.size
_STREAM_FIELDS = struct.Struct(">II")
_U32 = struct.Struct(">I")


@dataclass(frozen=True)
class Header:
    """A decoded Moat packet header."""

    kind: int
    flags: int
    cid: bytes
    epoch: int
    pn: int
    body_len: int


@dataclass(frozen=True)
class Frame:
    """A decoded Moat frame."""

    type: int
    flags: int
    payload: bytes


def build_header(
    kind: int,
    cid: bytes,
    epoch: int,
    pn: int,
    body_len: int,
    flags: int = 0,
) -> bytes:
    """Encode a 17-byte packet header."""
    if len(cid) != 8:
        raise ValueError("cid must be 8 bytes")
    return _HEADER.pack(kind, flags, cid, epoch, pn, body_len)


def build_packet(
    kind: int,
    cid: bytes,
    epoch: int,
    pn: int,
    body: bytes,
    flags: int = 0,
) -> bytes:
    """Encode a complete packet: header plus ``body``."""
    return build_header(kind, cid, epoch, pn, len(body), flags) + bytes(body)


def build_frame(frame_type: int, flags: int, payload: bytes) -> bytes:
    """Encode one generic frame: type, flags, length and payload."""
    if len(payload) > 0xFFFF:
        raise ValueError("frame payload is too large")
    return _FRAME_HEADER.pack(frame_type, flags, len(payload)) + bytes(payload)


def build_stream_frame(stream_id: int, offset: int, data: bytes, fin: bool = False) -> bytes:
    """Encode a STREAM frame carrying ``data`` at ``offset``."""
    flags = FRAME_FIN if fin else 0
    payload = _STREAM_FIELDS.pack(stream_id, offset) + bytes(data)
    return build_frame(FRAME_STREAM, flags, payload)


def build_ping_frame(token: int) -> bytes:
    """Encode a PING frame carrying a 32-bit token."""
    return build_frame(FRAME_PING, 0, _U32.pack(token))


def build_pong_frame(token: int) -> bytes:
    """Encode a PONG frame echoing a 32-bit token."""
    return build_frame(FRAME_PONG, 0, _U32.pack(token))


def parse_header(datagram: bytes) -> Header:
    """Decode the header of one datagram; raise ProtocolError when truncated."""
    if len(datagram) < HEADER_SIZE:
        raise ProtocolError("malformed_packet", "datagram is shorter than the packet header")
    kind, flags, cid, epoch, pn, body_len = _HEADER.unpack_from(datagram, 0)
    return Header(kind=kind, flags=flags, cid=cid, epoch=epoch, pn=pn, body_len=body_len)


def _parse_frame(body: bytes, position: int) -> tuple[Frame, int]:
    """Decode the frame starting at ``position`` and return it with the next offset."""
    if position + _FRAME_HEADER_SIZE > len(body):
        raise ProtocolError("malformed_frames", "truncated frame header")
    frame_type, flags, length = _FRAME_HEADER.unpack_from(body, position)
    position += _FRAME_HEADER_SIZE
    if position + length > len(body):
        raise ProtocolError("malformed_frames", "frame length exceeds the packet body")
    payload = bytes(body[position : position + length])
    _check_frame(frame_type, flags, payload)
    return Frame(type=frame_type, flags=flags, payload=payload), position + length


def _check_frame(frame_type: int, flags: int, payload: bytes) -> None:
    """Validate the flags and payload shape of one decoded frame."""
    if frame_type == FRAME_STREAM:
        if flags & ~FRAME_FIN:
            raise ProtocolError("malformed_frames", "reserved STREAM flags are set")
        if len(payload) < _STREAM_FIELDS.size:
            raise ProtocolError("malformed_frames", "STREAM payload is too short")
        return
    if frame_type in (FRAME_PING, FRAME_PONG):
        if flags != 0:
            raise ProtocolError("malformed_frames", "PING/PONG flags must be zero")
        if len(payload) != _U32.size:
            raise ProtocolError("malformed_frames", "PING/PONG payload must be 4 bytes")
        return
    if flags == 0:
        return
    if flags == FRAME_CRITICAL:
        raise ProtocolError("unknown_critical_frame", f"unknown critical frame type {frame_type}")
    raise ProtocolError("malformed_frames", "reserved flags on an unknown frame type")


def decode_frames(body: bytes) -> list[Frame]:
    """Decode the frames carried by a packet body; raise ProtocolError when malformed."""
    if not body:
        raise ProtocolError("empty_packet", "packet body carries no frames")
    frames: list[Frame] = []
    position = 0
    while position < len(body):
        if len(frames) >= MAX_FRAMES:
            raise ProtocolError("too_many_frames", f"packet carries more than {MAX_FRAMES} frames")
        frame, position = _parse_frame(body, position)
        frames.append(frame)
    if position != len(body):
        raise ProtocolError("malformed_frames", "trailing bytes after the last frame")
    return frames
