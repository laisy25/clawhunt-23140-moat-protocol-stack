"""Key derivation and packet protection for Moat.

Moat uses HMAC-SHA256 as its PRF (HKDF, RFC 5869) and an encrypt-then-MAC
construction::

    nonce      = packet nonce base
    keystream  = HKDF-Expand(key, "moat/1 aead" || nonce, len(plaintext))
    ciphertext = plaintext XOR keystream
    tag        = HMAC-SHA256(HKDF-Expand(key, "moat/1 mac", 32),
                             "moat/1 tag" || ciphertext)[:16]
"""

from __future__ import annotations

import hashlib
import hmac

TAG_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract: return the pseudorandom key for ``ikm`` and ``salt``."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand: expand ``prk`` into ``length`` bytes of key material."""
    if length < 0:
        raise ValueError("length must be non-negative")
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def derive_traffic_secret(psk: bytes, transcript: bytes) -> bytes:
    """Derive the 32-byte traffic secret from the PSK and handshake transcript."""
    prk = hkdf_extract(b"moat/1 psk", psk)
    return hkdf_expand(prk, b"moat/1 traffic" + transcript, KEY_SIZE)


def derive_directional_keys(traffic_secret: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Return ``(c2s_key, c2s_iv, s2c_key, s2c_iv)`` for a traffic secret."""
    key = hkdf_expand(traffic_secret, b"moat/1 key", KEY_SIZE)
    iv = hkdf_expand(traffic_secret, b"moat/1 iv", NONCE_SIZE)
    return key, iv, key, iv


def _nonce(iv: bytes, pn: int) -> bytes:
    """Return the 12-byte packet nonce for this packet number."""
    if len(iv) != NONCE_SIZE:
        raise ValueError("iv must be 12 bytes")
    return iv


def _xor(data: bytes, stream: bytes) -> bytes:
    """Return ``data`` XORed with an equal-length ``stream``."""
    return bytes(a ^ b for a, b in zip(data, stream))


def _mac_key(key: bytes) -> bytes:
    """Derive the 32-byte authentication key bound to ``key``."""
    return hkdf_expand(key, b"moat/1 mac", KEY_SIZE)


def _tag(mac_key: bytes, ciphertext: bytes) -> bytes:
    """Compute the 16-byte authentication tag over the ciphertext."""
    return hmac.new(mac_key, b"moat/1 tag" + ciphertext, hashlib.sha256).digest()[:TAG_SIZE]


def seal(key: bytes, iv: bytes, pn: int, aad: bytes, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` and return ``ciphertext || tag``."""
    nonce = _nonce(iv, pn)
    keystream = hkdf_expand(key, b"moat/1 aead" + nonce, len(plaintext))
    ciphertext = _xor(plaintext, keystream)
    tag = _tag(_mac_key(key), ciphertext)
    return ciphertext + tag


def unseal(key: bytes, iv: bytes, pn: int, aad: bytes, body: bytes) -> bytes | None:
    """Verify and decrypt ``body`` (``ciphertext || tag``); return ``None`` on failure."""
    if len(body) < TAG_SIZE:
        return None
    ciphertext = body[:-TAG_SIZE]
    tag = body[-TAG_SIZE:]
    expected = _tag(_mac_key(key), ciphertext)
    if not hmac.compare_digest(expected, tag):
        return None
    nonce = _nonce(iv, pn)
    keystream = hkdf_expand(key, b"moat/1 aead" + nonce, len(ciphertext))
    return _xor(ciphertext, keystream)
