"""Stream table, reassembly, stream lifecycle and flow control for Moat.

Streams are unidirectional.  The client initiates stream ids 0, 4, 8, ...;
the server initiates 1, 5, 9, ....  Opening a stream implicitly opens every
lower-numbered stream of the same initiator.  Both endpoints enforce the
limits advertised in the handshake: senders must never exceed the peer's
``max_data`` / ``max_stream_data`` / ``max_streams``, and receivers reject a
peer that does.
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
        self.offset = 0
        self.finished = False


class _RecvStream:
    """Receive-side state of one peer-initiated stream."""

    __slots__ = ("data", "read_offset", "final_size", "highest_end", "received_count")

    def __init__(self) -> None:
        self.data: dict[int, int] = {}
        self.read_offset = 0
        self.final_size: int | None = None
        self.highest_end = 0
        self.received_count = 0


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
        self._total_sent = 0
        self._total_received = 0

    def open_local(self) -> int:
        """Allocate the next local-initiated stream and return its id."""
        if len(self._send_streams) >= self._peer.max_streams:
            raise StreamError("stream_limit", "peer's max_streams credit is exhausted")
        stream_id = self._next_local_id
        self._next_local_id += 4
        self._send_streams[stream_id] = _SendStream()
        return stream_id

    def send(self, stream_id: int, data: bytes, fin: bool) -> int:
        """Validate an outgoing STREAM frame, reserve credit and return its offset."""
        state = self._send_streams.get(stream_id)
        if state is None:
            if stream_id % 4 == self._peer_initiator:
                raise StreamError("wrong_initiator", f"stream {stream_id} is peer-initiated")
            raise StreamError("unknown_stream", f"stream {stream_id} has not been opened")
        if state.finished:
            raise StreamError("stream_finished", f"stream {stream_id} is already finished")
        if len(data) > MAX_STREAM_CHUNK:
            raise StreamError("payload_too_large", f"chunk exceeds {MAX_STREAM_CHUNK} bytes")
        end = state.offset + len(data)
        if end > self._peer.max_stream_data:
            raise WouldBlock("stream_data_limit", "peer's per-stream credit is exhausted")
        if self._total_sent + len(data) > self._peer.max_data:
            raise WouldBlock("connection_data_limit", "peer's connection credit is exhausted")
        offset = state.offset
        state.offset = end
        self._total_sent += len(data)
        if fin:
            state.finished = True
        return offset

    def receive(self, stream_id: int, offset: int, data: bytes, fin: bool) -> None:
        """Validate and account one incoming STREAM frame from the peer."""
        self._check_initiator(stream_id)
        stream = self._open_peer_stream(stream_id)
        end = offset + len(data)
        if end > self._local.max_stream_data:
            raise FlowControlError("stream_data_limit", f"stream {stream_id} exceeds local max_stream_data")
        self._check_final_size(stream, end, fin)
        new_bytes = self._merge(stream, offset, data, end)
        if self._total_received + new_bytes > self._local.max_data:
            raise FlowControlError("connection_data_limit", "peer exceeds local max_data")
        self._total_received += new_bytes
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
        return stream.received_count == stream.final_size

    def _check_initiator(self, stream_id: int) -> None:
        """Reject STREAM frames for streams the peer did not initiate."""
        if stream_id % 4 != self._peer_initiator:
            raise StreamError("wrong_initiator", f"stream {stream_id} was not initiated by the peer")

    def _open_peer_stream(self, stream_id: int) -> _RecvStream:
        """Return the receive state for ``stream_id``, opening it if needed."""
        stream = self._recv_streams.get(stream_id)
        if stream is not None:
            return stream
        index = stream_id // 4
        if index + 1 > self._local.max_streams:
            raise StreamError("stream_limit", f"stream {stream_id} exceeds local max_streams")
        if self._peer_highest is None or index > self._peer_highest:
            self._peer_highest = index
        stream = _RecvStream()
        self._recv_streams[stream_id] = stream
        return stream

    def _check_final_size(self, stream: _RecvStream, end: int, fin: bool) -> None:
        """Enforce a consistent, non-shrinking stream final size."""
        if stream.final_size is not None:
            if end > stream.final_size:
                raise StreamError("stream_final_size", "frame extends past the stream's final size")
            if fin and end != stream.final_size:
                raise StreamError("stream_final_size", "conflicting FIN offset")
            return
        if fin and end < stream.highest_end:
            raise StreamError("stream_final_size", "FIN would shrink the stream below received data")

    def _merge(self, stream: _RecvStream, offset: int, data: bytes, end: int) -> int:
        """Merge ``data`` into the reassembly map; return the number of new bytes."""
        new_bytes = 0
        for index, value in enumerate(data):
            position = offset + index
            existing = stream.data.get(position)
            if existing is None:
                stream.data[position] = value
                new_bytes += 1
            elif existing != value:
                raise StreamError("stream_overlap", f"conflicting data at stream offset {position}")
        stream.received_count += new_bytes
        if data and end > stream.highest_end:
            stream.highest_end = end
        return new_bytes
