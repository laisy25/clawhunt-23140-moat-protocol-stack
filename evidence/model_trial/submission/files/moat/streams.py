"""Stream table, reassembly and flow control for Moat.

Streams are unidirectional.  The client initiates stream ids 0, 4, 8, ...;
the server initiates 1, 5, 9, ....  Opening a stream implicitly opens every
lower-numbered stream of the same initiator.  Each endpoint advertises
``max_data``, ``max_stream_data`` and ``max_streams`` in the handshake.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import FlowControlError, StreamError, WouldBlock
from .wire import MAX_STREAM_CHUNK


@dataclass(frozen=True)
class Limits:
    """Receive limits advertised by one endpoint."""

    max_data: int
    max_stream_data: int
    max_streams: int


class _SendStream:
    """Send-side state of one local-initiated stream."""

    __slots__ = ("offset", "finished")

    def __init__(self) -> None:
        """Create send state at offset 0 that is not yet finished."""
        self.offset = 0
        self.finished = False


class _RecvStream:
    """Receive-side state of one peer-initiated stream."""

    __slots__ = ("data", "read_offset", "final_size")

    def __init__(self) -> None:
        """Create empty receive state with no known final size."""
        self.data: dict[int, int] = {}
        self.read_offset = 0
        self.final_size: int | None = None


class StreamTable:
    """Tracks local send streams and peer receive streams for one connection."""

    def __init__(self, role: str, local_limits: Limits, peer_limits: Limits) -> None:
        """Create a table for ``role`` with local and peer-advertised limits."""
        self._local = local_limits
        self._peer = peer_limits
        self._local_initiator = 0 if role == "client" else 1
        self._peer_initiator = 1 if role == "client" else 0
        self._send_streams: dict[int, _SendStream] = {}
        self._local_count = 0
        self._recv_streams: dict[int, _RecvStream] = {}
        self._peer_highest: int | None = None
        self._received_bytes = 0
        self._sent_bytes = 0

    def open_local(self) -> int:
        """Allocate the next local-initiated stream and return its id."""
        if self._local_count + 1 > self._peer.max_streams:
            raise StreamError("stream_limit", "peer max_streams would be exceeded")
        index = self._local_count
        self._local_count += 1
        stream_id = self._local_initiator + 4 * index
        self._send_streams[stream_id] = _SendStream()
        return stream_id

    def send(self, stream_id: int, data: bytes, fin: bool) -> int:
        """Validate an outgoing STREAM frame and return its stream offset."""
        state = self._lookup_send(stream_id)
        if state.finished:
            raise StreamError("stream_finished", f"stream {stream_id} is already finished")
        if len(data) > MAX_STREAM_CHUNK:
            raise StreamError("payload_too_large", f"chunk exceeds {MAX_STREAM_CHUNK} bytes")
        self._check_credit(state.offset, len(data))
        offset = state.offset
        state.offset += len(data)
        self._sent_bytes += len(data)
        if fin:
            state.finished = True
        return offset

    def receive(self, stream_id: int, offset: int, data: bytes, fin: bool) -> None:
        """Store one incoming STREAM frame after all validation checks pass."""
        stream = self._open_peer_stream(stream_id)
        end = offset + len(data)
        if end > self._local.max_stream_data:
            raise FlowControlError("stream_data_limit", f"stream {stream_id} exceeds max_stream_data")
        self._check_final_size(stream, offset, end, fin)
        new_bytes = self._check_overlap(stream, offset, data)
        if self._received_bytes + new_bytes > self._local.max_data:
            raise FlowControlError("connection_data_limit", "connection exceeds max_data")
        for index, value in enumerate(data):
            stream.data[offset + index] = value
        self._received_bytes += new_bytes
        if fin:
            stream.final_size = end

    def recv_stream(self, stream_id: int) -> bytes:
        """Return and consume contiguous buffered bytes for a peer stream."""
        if stream_id % 4 != self._peer_initiator:
            raise StreamError("wrong_initiator", f"stream {stream_id} is local-initiated")
        stream = self._recv_streams.get(stream_id)
        if stream is None:
            if self._peer_highest is not None and stream_id // 4 <= self._peer_highest:
                return b""
            raise StreamError("unknown_stream", f"stream {stream_id} has not been opened")
        out = bytearray()
        while stream.read_offset in stream.data:
            out.append(stream.data[stream.read_offset])
            stream.read_offset += 1
        return bytes(out)

    def stream_finished(self, stream_id: int) -> bool:
        """Return whether ``stream_id`` has a known final size that is fully received."""
        stream = self._recv_streams.get(stream_id)
        if stream is None or stream.final_size is None:
            return False
        return all(position in stream.data for position in range(stream.final_size))

    def _lookup_send(self, stream_id: int) -> _SendStream:
        """Return the send state for a local stream or raise a StreamError."""
        state = self._send_streams.get(stream_id)
        if state is not None:
            return state
        if stream_id % 4 == self._peer_initiator:
            raise StreamError("wrong_initiator", f"stream {stream_id} is peer-initiated")
        raise StreamError("unknown_stream", f"stream {stream_id} has not been opened")

    def _check_credit(self, offset: int, length: int) -> None:
        """Raise ``WouldBlock`` when the peer's flow-control credit is exhausted."""
        if offset + length > self._peer.max_stream_data:
            raise WouldBlock("stream_data_limit", "peer max_stream_data would be exceeded")
        if self._sent_bytes + length > self._peer.max_data:
            raise WouldBlock("connection_data_limit", "peer max_data would be exceeded")

    def _check_final_size(self, stream: _RecvStream, offset: int, end: int, fin: bool) -> None:
        """Enforce a consistent, non-shrinking final size for ``stream``."""
        final = stream.final_size
        if fin:
            if final is not None and final != end:
                raise StreamError("stream_final_size", "conflicting FIN confirms a different final size")
            if stream.data and end <= max(stream.data):
                raise StreamError("stream_final_size", "FIN ends below already received data")
            return
        if final is not None and end > final:
            raise StreamError("stream_final_size", "frame extends past the known final size")

    def _check_overlap(self, stream: _RecvStream, offset: int, data: bytes) -> int:
        """Reject conflicting overlaps and return the number of new unique bytes."""
        new_bytes = 0
        for index, value in enumerate(data):
            existing = stream.data.get(offset + index)
            if existing is None:
                new_bytes += 1
            elif existing != value:
                raise StreamError("stream_overlap", "conflicting bytes for an already received range")
        return new_bytes

    def _open_peer_stream(self, stream_id: int) -> _RecvStream:
        """Return the receive state for ``stream_id``, enforcing parity and limits."""
        if stream_id % 4 != self._peer_initiator:
            raise StreamError("wrong_initiator", f"stream {stream_id} was not initiated by the peer")
        index = stream_id // 4
        if index + 1 > self._local.max_streams:
            raise StreamError("stream_limit", f"stream {stream_id} exceeds max_streams")
        stream = self._recv_streams.get(stream_id)
        if stream is not None:
            return stream
        if self._peer_highest is None or index > self._peer_highest:
            self._peer_highest = index
        stream = _RecvStream()
        self._recv_streams[stream_id] = stream
        return stream
