"""Application-packet protection, packet numbers and replay state."""

from __future__ import annotations

from .crypto import TAG_SIZE, seal, unseal
from .wire import EPOCH_APPLICATION, KIND_LEGACY, KIND_PROTECTED, build_header

WINDOW_SIZE = 64


class Session:
    """Protects and unprotects application packets for one connection."""

    def __init__(
        self,
        cid: bytes,
        send_key: bytes,
        send_iv: bytes,
        recv_key: bytes,
        recv_iv: bytes,
    ) -> None:
        """Create a session with send and receive traffic keys."""
        self._cid = cid
        self._send_key = send_key
        self._send_iv = send_iv
        self._recv_key = recv_key
        self._recv_iv = recv_iv
        self.send_pn = 1
        self._largest: int | None = None

    def protect(self, kind: int, frames: bytes) -> bytes:
        """Protect ``frames`` and return one complete application datagram."""
        pn = self.send_pn
        if kind == KIND_LEGACY:
            header = build_header(KIND_LEGACY, self._cid, EPOCH_APPLICATION, pn, len(frames))
            datagram = header + frames
        else:
            header = build_header(KIND_PROTECTED, self._cid, EPOCH_APPLICATION, pn, len(frames) + TAG_SIZE)
            datagram = header + seal(self._send_key, self._send_iv, pn, header, frames)
        self.send_pn += 1
        return datagram

    def unprotect(self, kind: int, pn: int, header: bytes, body: bytes) -> bytes | None:
        """Authenticate and decrypt one application body; return ``None`` if invalid."""
        if not self._accept(pn):
            return None
        if kind == KIND_LEGACY:
            return body
        return unseal(self._recv_key, self._recv_iv, pn, header, body)

    def _accept(self, pn: int) -> bool:
        """Record ``pn`` and report whether it is inside the replay window."""
        largest = self._largest
        if largest is None or pn > largest:
            self._largest = pn
            return True
        return largest - pn < WINDOW_SIZE
