"""Application-packet protection, packet numbers and replay protection."""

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
        """Create a session with independent send and receive traffic keys."""
        self._cid = cid
        self._send_key = send_key
        self._send_iv = send_iv
        self._recv_key = recv_key
        self._recv_iv = recv_iv
        self.send_pn = 1
        self._largest: int | None = None
        self._bitmap = 0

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

        Authentication happens before the replay window is consulted, so an
        unauthenticated packet can never advance or poison replay state.
        """
        if kind == KIND_LEGACY:
            return body if self._accept(pn) else None
        plaintext = unseal(self._recv_key, self._recv_iv, pn, header, body)
        if plaintext is None:
            return None
        if not self._accept(pn):
            return None
        return plaintext

    def _accept(self, pn: int) -> bool:
        """Check and record ``pn`` in the sliding replay window."""
        largest = self._largest
        if largest is None:
            self._largest = pn
            self._bitmap = 1
            return True
        if pn > largest + WINDOW_SIZE:
            return False
        if pn > largest:
            shift = pn - largest
            self._bitmap = ((self._bitmap << shift) | 1) & _WINDOW_MASK
            self._largest = pn
            return True
        delta = largest - pn
        if delta >= WINDOW_SIZE:
            return False
        if self._bitmap & (1 << delta):
            return False
        self._bitmap |= 1 << delta
        return True
