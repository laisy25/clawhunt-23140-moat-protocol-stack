"""Exception hierarchy for the Moat protocol stack."""

from __future__ import annotations


class MoatError(Exception):
    """Base class for every error raised by the Moat stack.

    Attributes:
        code: Stable machine-readable error code (see ``docs/SPEC.md``).
    """

    def __init__(self, code: str, message: str = "") -> None:
        """Store the stable ``code`` and a human-readable ``message``."""
        self.code = code
        text = f"{code}: {message}" if message else code
        super().__init__(text)


class ProtocolError(MoatError):
    """A wire-level or authenticated-frame violation by the peer."""


class SecurityError(MoatError):
    """A handshake, authentication, version or state-machine violation."""


class FlowControlError(MoatError):
    """The peer exceeded an advertised flow-control or resource limit."""


class StreamError(MoatError):
    """A stream lifecycle, reassembly or stream-ID violation."""


class WouldBlock(MoatError):
    """A local send would exceed the peer's flow-control credit (non-fatal)."""


class ConnectionClosed(MoatError):
    """A local API call was made on a closed connection."""
