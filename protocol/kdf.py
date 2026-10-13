"""Per-level, per-direction key derivation (proposal Section 4.4, layer 1).

(K_L, IV_L) = Ascon-CXOF128(secret || L || direction || tag_len || epoch, custom="ACES-V2-KDF")

A frame whose level bits are altered is therefore processed with a different key and
fails authentication, and a key is never used with more than one tag length.
"""
from dataclasses import dataclass

from .constants import LEVELS
from .crypto import KEY_LEN, NONCE_LEN, cxof

KDF_CUSTOM = b"ACES-V2-KDF"
UPDATE_CUSTOM = b"ACES-V2-UPDATE"


@dataclass(frozen=True)
class TrafficKeys:
    key: bytes
    iv: bytes


def derive_traffic_keys(secret: bytes, level: int, direction: int, epoch: int = 0) -> TrafficKeys:
    """direction: 0 = initiator->responder, 1 = responder->initiator."""
    if level not in LEVELS or direction not in (0, 1):
        raise ValueError("invalid level or direction")
    info = bytes([level, direction, LEVELS[level].tag_len]) + epoch.to_bytes(4, "big")
    okm = cxof(secret + info, KEY_LEN + NONCE_LEN, KDF_CUSTOM)
    return TrafficKeys(okm[:KEY_LEN], okm[KEY_LEN:])


def update_secret(secret: bytes) -> bytes:
    """One-way key update for Levels 1-2 (old secret is erased by the caller: forward secrecy)."""
    return cxof(secret, 32, UPDATE_CUSTOM)


def make_nonce(iv: bytes, sender_id: int, seq: int) -> bytes:
    """Implicit nonce: IV XOR (zero padding || sender_id (1 B) || seq (8 B)), as in OSCORE/TLS 1.3."""
    block = bytes(NONCE_LEN - 9) + bytes([sender_id & 0xFF]) + seq.to_bytes(8, "big")
    return bytes(a ^ b for a, b in zip(iv, block))
