"""Application-packet protection, packet numbers and replay state."""

from __future__ import annotations

from .crypto import TAG_SIZE, seal, unseal
from .wire import EPOCH_APPLICATION, KIND_LEGACY, KIND_PROTECTED, build_header

WINDOW_SIZE = 64
_WINDOW_MASK = (1 << WINDOW_SIZE) - 1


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
        self._seen = 0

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
        """Authenticate and decrypt one application body; return ``None`` if invalid.

        The replay window is consulted only after the body has been
        authenticated, so unauthenticated packets never change replay state.
        """
        if kind == KIND_LEGACY:
            plaintext = bytes(body)
        elif kind == KIND_PROTECTED:
            plaintext = unseal(self._recv_key, self._recv_iv, pn, header, body)
            if plaintext is None:
                return None
        else:
            return None
        if not self._accept(pn):
            return None
        return plaintext

    def _accept(self, pn: int) -> bool:
        """Record ``pn`` in the sliding window and report whether it is fresh."""
        largest = self._largest
        if largest is None:
            self._largest = pn
            self._seen = 1
            return True
        if pn > largest:
            shift = pn - largest
            if shift > WINDOW_SIZE:
                return False
            if shift >= WINDOW_SIZE:
                self._seen = 1
            else:
                self._seen = ((self._seen << shift) | 1) & _WINDOW_MASK
            self._largest = pn
            return True
        distance = largest - pn
        if distance >= WINDOW_SIZE:
            return False
        bit = 1 << distance
        if self._seen & bit:
            return False
        self._seen |= bit
        return True
