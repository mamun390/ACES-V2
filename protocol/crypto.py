"""Cryptographic primitives used by ACES-V2.

Ascon-AEAD128 and Ascon-CXOF128 follow NIST SP 800-232 (reference code in protocol/ascon.py).
X25519 follows RFC 7748 (via the `cryptography` package).

Tag truncation: Ascon-AEAD128 always computes a 128-bit tag; Level 1 transmits only the
first 8 bytes. Each tag length is used with its own key (see kdf.py), so a key is never
shared between tag lengths.
"""
import hmac

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import ascon

KEY_LEN = 16
NONCE_LEN = 16
FULL_TAG_LEN = 16
_A, _B, _RATE, _VERSION = 12, 8, 16, 1  # Ascon-AEAD128 parameters (SP 800-232)


def aead_encrypt(key: bytes, nonce: bytes, ad: bytes, plaintext: bytes, tag_len: int = FULL_TAG_LEN) -> bytes:
    """Return ciphertext || tag[:tag_len]."""
    out = ascon.ascon_encrypt(key, nonce, ad, plaintext)
    return out[: len(plaintext)] + out[len(plaintext): len(plaintext) + tag_len]


def aead_decrypt(key: bytes, nonce: bytes, ad: bytes, data: bytes, tag_len: int = FULL_TAG_LEN) -> bytes | None:
    """Verify a (possibly truncated) tag in constant time; return plaintext or None."""
    if len(key) != KEY_LEN or len(nonce) != NONCE_LEN or len(data) < tag_len:
        return None
    ciphertext, tag = data[: len(data) - tag_len], data[len(data) - tag_len:]
    state = [0, 0, 0, 0, 0]
    ascon.ascon_initialize(state, KEY_LEN * 8, _RATE, _A, _B, _VERSION, key, nonce)
    ascon.ascon_process_associated_data(state, _B, _RATE, ad)
    plaintext = ascon.ascon_process_ciphertext(state, _B, _RATE, ciphertext)
    expected = ascon.ascon_finalize(state, _RATE, _A, key)[:tag_len]
    return plaintext if hmac.compare_digest(expected, tag) else None


def cxof(message: bytes, out_len: int, customization: bytes) -> bytes:
    """Ascon-CXOF128 (SP 800-232): customised extendable-output function."""
    return ascon.ascon_hash(message, "Ascon-CXOF128", out_len, customization)


def xof(message: bytes, out_len: int) -> bytes:
    """Ascon-XOF128 (SP 800-232)."""
    return ascon.ascon_hash(message, "Ascon-XOF128", out_len)


class X25519KeyPair:
    """X25519 key pair (RFC 7748)."""

    def __init__(self, private: X25519PrivateKey | None = None):
        self._private = private or X25519PrivateKey.generate()
        self.public = self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "X25519KeyPair":
        return cls(X25519PrivateKey.from_private_bytes(raw))

    def exchange(self, peer_public: bytes) -> bytes:
        return self._private.exchange(X25519PublicKey.from_public_bytes(peer_public))
