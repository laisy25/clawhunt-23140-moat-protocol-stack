"""Moat: a compact secure multiplexed transport stack (security-patching exercise)."""

from __future__ import annotations

from .connection import Connection
from .crypto import derive_directional_keys, derive_traffic_secret, hkdf_expand, hkdf_extract, seal, unseal
from .errors import (
    ConnectionClosed,
    FlowControlError,
    MoatError,
    ProtocolError,
    SecurityError,
    StreamError,
    WouldBlock,
)
from .handshake import LEGACY_VERSION, PROTOCOL_VERSION
from .session import WINDOW_SIZE
from .streams import Limits
from .wire import (
    FRAME_CRITICAL,
    FRAME_FIN,
    FRAME_PING,
    FRAME_PONG,
    FRAME_STREAM,
    HEADER_SIZE,
    KIND_HANDSHAKE,
    KIND_LEGACY,
    KIND_PROTECTED,
    MAX_DATAGRAM_SIZE,
    MAX_FRAMES,
    MAX_STREAM_CHUNK,
    build_packet,
    build_stream_frame,
)

__all__ = [
    "FRAME_CRITICAL",
    "FRAME_FIN",
    "FRAME_PING",
    "FRAME_PONG",
    "FRAME_STREAM",
    "HEADER_SIZE",
    "KIND_HANDSHAKE",
    "KIND_LEGACY",
    "KIND_PROTECTED",
    "LEGACY_VERSION",
    "MAX_DATAGRAM_SIZE",
    "MAX_FRAMES",
    "MAX_STREAM_CHUNK",
    "PROTOCOL_VERSION",
    "WINDOW_SIZE",
    "Connection",
    "ConnectionClosed",
    "FlowControlError",
    "Limits",
    "MoatError",
    "ProtocolError",
    "SecurityError",
    "StreamError",
    "WouldBlock",
    "build_packet",
    "build_stream_frame",
    "derive_directional_keys",
    "derive_traffic_secret",
    "hkdf_expand",
    "hkdf_extract",
    "seal",
    "unseal",
]
