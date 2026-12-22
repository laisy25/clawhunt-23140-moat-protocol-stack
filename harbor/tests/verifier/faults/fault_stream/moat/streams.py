"""Stream table, reassembly and flow control for Moat.

Streams are unidirectional.  The client initiates stream ids 0, 4, 8, ...;
the server initiates 1, 5, 9, ....  Opening a stream implicitly opens every
lower-numbered stream of the same initiator.  Each endpoint advertises
``max_data``, ``max_stream_data`` and ``max_streams`` in the handshake.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import StreamError, WouldBlock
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
        self.offset = 0
        self.finished = False


class _RecvStream:
    """Receive-side state of one peer-initiated stream."""

    __slots__ = ("data", "read_offset", "final_size")

    def __init__(self) -> None:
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
        self._next_local_id = self._local_initiator
        self._recv_streams: dict[int, _RecvStream] = {}
        self._peer_highest: int | None = None

    def open_local(self) -> int:
        """Allocate the next local-initiated stream and return its id."""
        stream_id = self._next_local_id
        self._next_local_id += 4
        self._send_streams[stream_id] = _SendStream()
        return stream_id

    def send(self, stream_id: int, data: bytes, fin: bool) -> int:
        """Validate an outgoing STREAM frame and return its stream offset."""
        state = self._send_streams.get(stream_id)
        if state is None:
            if stream_id % 4 == self._peer_initiator:
                raise StreamError("wrong_initiator", f"stream {stream_id} is peer-initiated")
            raise StreamError("unknown_stream", f"stream {stream_id} has not been opened")
        if state.finished:
            raise StreamError("stream_finished", f"stream {stream_id} is already finished")
        if len(data) > MAX_STREAM_CHUNK:
            raise StreamError("payload_too_large", f"chunk exceeds {MAX_STREAM_CHUNK} bytes")
        offset = state.offset
        state.offset += len(data)
        if fin:
            state.finished = True
        return offset

    def receive(self, stream_id: int, offset: int, data: bytes, fin: bool) -> None:
        """Store one incoming STREAM frame from the peer."""
        stream = self._open_peer_stream(stream_id)
        for index, value in enumerate(data):
            stream.data[offset + index] = value
        if fin:
            stream.final_size = offset + len(data)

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

    def _open_peer_stream(self, stream_id: int) -> _RecvStream:
        """Return the receive state for ``stream_id``, opening it if needed."""
        stream = self._recv_streams.get(stream_id)
        if stream is not None:
            return stream
        index = stream_id // 4
        if self._peer_highest is None or index > self._peer_highest:
            self._peer_highest = index
        stream = _RecvStream()
        self._recv_streams[stream_id] = stream
        return stream
