"""Connection state machine and public API for Moat."""

from __future__ import annotations

import hmac
import os
import struct

from .crypto import derive_directional_keys, derive_traffic_secret
from .errors import (
    ConnectionClosed,
    MoatError,
    ProtocolError,
    SecurityError,
    StreamError,
)
from .handshake import (
    LEGACY_VERSION,
    MAC_SIZE,
    MSG_CLIENT_FINISHED,
    MSG_CLIENT_HELLO,
    MSG_SERVER_HELLO,
    PROTOCOL_VERSION,
    ClientHello,
    ServerHello,
    client_hello_payload,
    client_mac,
    full_transcript,
    parse_client_hello,
    parse_server_hello,
    select_version,
    server_hello_fields,
    server_mac,
    validate_limits,
)
from .session import Session
from .streams import Limits, StreamTable
from .wire import (
    EPOCH_APPLICATION,
    EPOCH_HANDSHAKE,
    FRAME_FIN,
    FRAME_PING,
    FRAME_PONG,
    FRAME_STREAM,
    HEADER_SIZE,
    KIND_HANDSHAKE,
    KIND_LEGACY,
    KIND_PROTECTED,
    MAX_DATAGRAM_SIZE,
    Frame,
    Header,
    build_packet,
    build_ping_frame,
    build_pong_frame,
    build_stream_frame,
    decode_frames,
    parse_header,
)

_SUPPORTED_VERSIONS = (PROTOCOL_VERSION, LEGACY_VERSION)


class Connection:
    """One endpoint of a Moat connection.

    Public attributes:
        role: ``"client"`` or ``"server"``.
        state: ``"init"``, ``"handshaking"``, ``"established"`` or ``"closed"``.
        established: True once the handshake has completed on this endpoint.
        closed: True after a fatal protocol or security error.
        error_code: Error code that closed the connection (or ``None``).
        negotiated_version: Negotiated protocol version (``1`` or ``0``).
        local_limits: Limits this endpoint advertised to its peer.
        peer_limits: Limits received from the peer (``None`` before the hello).
    """

    def __init__(
        self,
        role: str,
        psk: bytes,
        cid: bytes,
        *,
        allow_legacy: bool = False,
        versions: tuple[int, ...] | None = None,
        max_data: int = 65536,
        max_stream_data: int = 16384,
        max_streams: int = 8,
    ) -> None:
        """Create an endpoint; both peers must share ``psk`` (32 bytes) and ``cid`` (8 bytes)."""
        if role not in ("client", "server"):
            raise ValueError(f"unknown role: {role!r}")
        if not isinstance(psk, (bytes, bytearray)) or len(psk) != 32:
            raise ValueError("psk must be 32 bytes")
        if not isinstance(cid, (bytes, bytearray)) or len(cid) != 8:
            raise ValueError("cid must be 8 bytes")
        limit_ok = 1 <= max_data <= 1 << 20 and 1 <= max_stream_data <= 1 << 20
        if not limit_ok or not 1 <= max_streams <= 64:
            raise ValueError("local limits are out of range")
        if versions is None:
            versions = _SUPPORTED_VERSIONS if allow_legacy else (PROTOCOL_VERSION,)
        chosen = tuple(sorted(set(versions)))
        if not chosen or any(version not in _SUPPORTED_VERSIONS for version in chosen):
            raise ValueError("versions must be a non-empty subset of (0, 1)")
        if LEGACY_VERSION in chosen and not allow_legacy:
            raise ValueError("legacy protocol version requires allow_legacy=True")
        self.role = role
        self.state = "init"
        self.established = False
        self.closed = False
        self.error_code: str | None = None
        self.negotiated_version: int | None = None
        self.local_limits = Limits(max_data, max_stream_data, max_streams)
        self.peer_limits: Limits | None = None
        self.last_pong: int | None = None
        self._psk = bytes(psk)
        self._cid = bytes(cid)
        self._allow_legacy = bool(allow_legacy)
        self._versions = chosen
        self._selected_version: int | None = None
        self._peer_limits_pending: Limits | None = None
        self._session: Session | None = None
        self._table: StreamTable | None = None
        self._ch_payload = b""
        self._sh_fields = b""
        self._server_mac = b""

    # ------------------------------------------------------------------ send
    def start(self) -> list[bytes]:
        """Start the handshake as the client and return the CLIENT_HELLO datagram."""
        if self.closed:
            raise ConnectionClosed("closed", "connection is closed")
        if self.role != "client":
            raise MoatError("role", "only the client starts a handshake")
        if self.state != "init":
            raise SecurityError("bad_state", "handshake was already started")
        nonce = os.urandom(32)
        limits = self.local_limits
        payload = client_hello_payload(
            self._versions[0],
            self._versions[-1],
            nonce,
            limits.max_data,
            limits.max_stream_data,
            limits.max_streams,
        )
        self._ch_payload = payload
        self.state = "handshaking"
        body = bytes([MSG_CLIENT_HELLO]) + payload
        return [build_packet(KIND_HANDSHAKE, self._cid, EPOCH_HANDSHAKE, 0, body)]

    def open_stream(self) -> int:
        """Allocate and return the next local-initiated stream id."""
        self._require_established()
        table = self._table
        if table is None:
            raise SecurityError("not_established", "handshake is not complete")
        return table.open_local()

    def send_stream(self, stream_id: int, data: bytes, *, fin: bool = False) -> list[bytes]:
        """Send one STREAM frame and return the datagram(s) to deliver to the peer."""
        self._require_established()
        table = self._table
        session = self._session
        if table is None or session is None:
            raise SecurityError("not_established", "handshake is not complete")
        payload = bytes(data)
        offset = table.send(stream_id, payload, fin)
        frame = build_stream_frame(stream_id, offset, payload, fin=fin)
        return [session.protect(self._app_kind(), frame)]

    def send_ping(self, token: int = 0) -> list[bytes]:
        """Send a PING frame carrying a 32-bit token."""
        self._require_established()
        session = self._session
        if session is None:
            raise SecurityError("not_established", "handshake is not complete")
        if isinstance(token, bool) or not isinstance(token, int) or not 0 <= token <= 0xFFFFFFFF:
            raise ValueError("token must be a 32-bit unsigned integer")
        return [session.protect(self._app_kind(), build_ping_frame(token))]

    # --------------------------------------------------------------- receive
    def receive(self, datagram: bytes) -> list[bytes]:
        """Process one incoming datagram and return any datagrams to send back.

        Malformed, unauthenticated and replayed packets are discarded silently.
        A handshake authentication/state error or an authenticated frame
        violation raises a :class:`MoatError` subclass and closes the connection.
        """
        if self.closed or not isinstance(datagram, (bytes, bytearray)):
            return []
        raw = bytes(datagram)
        if len(raw) > MAX_DATAGRAM_SIZE:
            return []
        try:
            header = parse_header(raw)
        except ProtocolError:
            return []
        if header.flags != 0 or header.cid != self._cid:
            return []
        if header.kind == KIND_HANDSHAKE:
            if header.epoch != EPOCH_HANDSHAKE:
                return []
            return self._receive_handshake(raw[HEADER_SIZE:])
        if header.epoch != EPOCH_APPLICATION:
            return []
        if not self.established or self._session is None:
            return []
        return self._receive_app(header, raw[:HEADER_SIZE], raw[HEADER_SIZE:])

    def recv_stream(self, stream_id: int) -> bytes:
        """Return and consume contiguous buffered bytes for a peer-initiated stream."""
        self._require_established()
        table = self._table
        if table is None:
            raise SecurityError("not_established", "handshake is not complete")
        return table.recv_stream(stream_id)

    def stream_finished(self, stream_id: int) -> bool:
        """Return whether a peer stream has a known final size that is fully received."""
        if self.closed or not self.established or self._table is None:
            return False
        return self._table.stream_finished(stream_id)

    # ------------------------------------------------------------- internals
    def _require_established(self) -> None:
        """Reject local application calls before the handshake has completed."""
        if self.closed:
            raise ConnectionClosed("closed", "connection is closed")
        if not self.established:
            raise SecurityError("not_established", "application data before handshake completion")

    def _app_kind(self) -> int:
        """Return the packet kind used for application data on this connection."""
        if self.negotiated_version == LEGACY_VERSION:
            return KIND_LEGACY
        return KIND_PROTECTED

    def _fail(self, code: str, message: str) -> None:
        """Mark the connection failed with ``code``; the caller raises the error."""
        self.state = "closed"
        self.closed = True
        self.error_code = code

    def _receive_app(self, header: Header, header_raw: bytes, body: bytes) -> list[bytes]:
        """Authenticate one application packet and process its frames."""
        if header.kind == KIND_PROTECTED:
            if self.negotiated_version != PROTOCOL_VERSION:
                return []
        elif header.kind == KIND_LEGACY:
            if not (self._allow_legacy and self.negotiated_version == LEGACY_VERSION):
                return []
        else:
            return []
        session = self._session
        if session is None:
            return []
        plaintext = session.unprotect(header.kind, header.pn, header_raw, body)
        if plaintext is None:
            return []
        try:
            frames = decode_frames(plaintext)
        except ProtocolError as exc:
            self._fail(exc.code, str(exc))
            raise
        return self._process_frames(frames)

    def _receive_handshake(self, body: bytes) -> list[bytes]:
        """Dispatch one handshake packet; structurally bad messages are dropped."""
        if len(body) < 2:
            return []
        msg_type = body[0]
        payload = body[1:]
        try:
            if self.role == "server":
                return self._server_handshake(msg_type, payload)
            return self._client_handshake(msg_type, payload)
        except ProtocolError:
            return []

    def _server_handshake(self, msg_type: int, payload: bytes) -> list[bytes]:
        """Handle a handshake message received by the server."""
        if self.state == "init" and msg_type == MSG_CLIENT_HELLO:
            return self._server_on_hello(payload)
        if self.state == "handshaking" and msg_type == MSG_CLIENT_FINISHED:
            return self._server_on_finished(payload)
        message = f"unexpected handshake message {msg_type} in state {self.state}"
        self._fail("bad_state", message)
        raise SecurityError("bad_state", message)

    def _client_handshake(self, msg_type: int, payload: bytes) -> list[bytes]:
        """Handle a handshake message received by the client."""
        if self.state == "handshaking" and msg_type == MSG_SERVER_HELLO:
            return self._client_on_hello(payload)
        message = f"unexpected handshake message {msg_type} in state {self.state}"
        self._fail("bad_state", message)
        raise SecurityError("bad_state", message)

    def _server_on_hello(self, payload: bytes) -> list[bytes]:
        """Process CLIENT_HELLO, select a version and answer with SERVER_HELLO."""
        hello: ClientHello = parse_client_hello(payload)
        validate_limits(hello.max_data, hello.max_stream_data, hello.max_streams)
        selected = select_version(hello.version_min, hello.version_max, self._versions)
        if selected is None:
            message = "no mutually supported protocol version"
            self._fail("no_common_version", message)
            raise SecurityError("no_common_version", message)
        nonce = os.urandom(32)
        limits = self.local_limits
        fields = server_hello_fields(
            selected,
            nonce,
            limits.max_data,
            limits.max_stream_data,
            limits.max_streams,
        )
        smac = server_mac(self._psk, self._cid, payload, fields)
        self._ch_payload = payload
        self._sh_fields = fields
        self._server_mac = smac
        self._selected_version = selected
        self._peer_limits_pending = Limits(hello.max_data, hello.max_stream_data, hello.max_streams)
        self.state = "handshaking"
        body = bytes([MSG_SERVER_HELLO]) + fields + smac
        return [build_packet(KIND_HANDSHAKE, self._cid, EPOCH_HANDSHAKE, 0, body)]

    def _server_on_finished(self, payload: bytes) -> list[bytes]:
        """Verify CLIENT_FINISHED and only then establish the connection."""
        if len(payload) != MAC_SIZE:
            return []
        expected = client_mac(self._psk, self._cid, self._ch_payload, self._sh_fields, self._server_mac)
        if not hmac.compare_digest(expected, payload):
            message = "client finished MAC verification failed"
            self._fail("bad_mac", message)
            raise SecurityError("bad_mac", message)
        version = self._selected_version
        if version is None:
            message = "handshake state is incomplete"
            self._fail("bad_state", message)
            raise SecurityError("bad_state", message)
        transcript = full_transcript(self._cid, self._ch_payload, self._sh_fields, self._server_mac, payload)
        self._install_session(transcript, version)
        self.established = True
        self.state = "established"
        return []

    def _client_on_hello(self, payload: bytes) -> list[bytes]:
        """Verify SERVER_HELLO and answer with CLIENT_FINISHED."""
        hello: ServerHello = parse_server_hello(payload)
        validate_limits(hello.max_data, hello.max_stream_data, hello.max_streams)
        if hello.selected_version not in self._versions:
            message = f"server selected unsupported version {hello.selected_version}"
            self._fail("bad_version", message)
            raise SecurityError("bad_version", message)
        fields = hello.fields()
        expected = server_mac(self._psk, self._cid, self._ch_payload, fields)
        if not hmac.compare_digest(expected, hello.server_mac):
            message = "server finished MAC verification failed"
            self._fail("bad_mac", message)
            raise SecurityError("bad_mac", message)
        cmac = client_mac(self._psk, self._cid, self._ch_payload, fields, hello.server_mac)
        transcript = full_transcript(self._cid, self._ch_payload, fields, hello.server_mac, cmac)
        self._sh_fields = fields
        self._server_mac = hello.server_mac
        self._peer_limits_pending = Limits(hello.max_data, hello.max_stream_data, hello.max_streams)
        self._install_session(transcript, hello.selected_version)
        self.established = True
        self.state = "established"
        body = bytes([MSG_CLIENT_FINISHED]) + cmac
        return [build_packet(KIND_HANDSHAKE, self._cid, EPOCH_HANDSHAKE, 0, body)]

    def _install_session(self, transcript: bytes, version: int) -> None:
        """Derive traffic keys from ``transcript`` and install session/stream state."""
        peer = self._peer_limits_pending
        if peer is None:
            message = "peer limits are missing"
            self._fail("bad_state", message)
            raise SecurityError("bad_state", message)
        secret = derive_traffic_secret(self._psk, transcript)
        c2s_key, c2s_iv, s2c_key, s2c_iv = derive_directional_keys(secret)
        if self.role == "client":
            send_key, send_iv, recv_key, recv_iv = c2s_key, c2s_iv, s2c_key, s2c_iv
        else:
            send_key, send_iv, recv_key, recv_iv = s2c_key, s2c_iv, c2s_key, c2s_iv
        self.peer_limits = peer
        self.negotiated_version = version
        self._session = Session(self._cid, send_key, send_iv, recv_key, recv_iv)
        self._table = StreamTable(self.role, self.local_limits, peer)

    def _process_frames(self, frames: list[Frame]) -> list[bytes]:
        """Apply authenticated frames and return any PONG datagrams."""
        outgoing: list[bytes] = []
        table = self._table
        if table is None:
            return outgoing
        for frame in frames:
            if frame.type == FRAME_STREAM:
                self._handle_stream_frame(table, frame)
            elif frame.type == FRAME_PING:
                token = struct.unpack(">I", frame.payload)[0]
                outgoing.append(self._send_pong(token))
            elif frame.type == FRAME_PONG:
                self.last_pong = struct.unpack(">I", frame.payload)[0]
        return outgoing

    def _handle_stream_frame(self, table: StreamTable, frame: Frame) -> None:
        """Parse and apply one STREAM frame; close on a fatal stream violation."""
        stream_id, offset = struct.unpack_from(">II", frame.payload, 0)
        data = bytes(frame.payload[8:])
        fin = bool(frame.flags & FRAME_FIN)
        try:
            table.receive(stream_id, offset, data, fin)
        except MoatError as exc:
            self._fail(exc.code, str(exc))
            raise

    def _send_pong(self, token: int) -> bytes:
        """Build the PONG datagram answering a PING token."""
        session = self._session
        if session is None:
            raise SecurityError("not_established", "handshake is not complete")
        return session.protect(self._app_kind(), build_pong_frame(token))
