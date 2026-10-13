"""ACES-V2 frame format (proposal Section 4.3).

    | control (1) | key ID (1) | partial seq (4/3/2) | ciphertext (n) | tag (16/16/8) |

control = version (2 bits) | level (2 bits) | flags (4 bits)
The header bytes (control, key ID, partial seq) are the AEAD associated data.
"""
from dataclasses import dataclass

from .constants import LEVELS, VERSION


class FrameError(ValueError):
    pass


@dataclass(frozen=True)
class Header:
    level: int
    flags: int
    kid: int
    partial_seq: int

    @property
    def spec(self):
        return LEVELS[self.level]

    def encode(self) -> bytes:
        control = (VERSION << 6) | (self.level << 4) | (self.flags & 0x0F)
        return bytes([control, self.kid & 0xFF]) + self.partial_seq.to_bytes(self.spec.seq_bytes, "big")


def encode_header(level: int, flags: int, kid: int, seq: int) -> Header:
    spec = LEVELS[level]
    return Header(level, flags, kid, seq & ((1 << (8 * spec.seq_bytes)) - 1))


def parse(frame: bytes) -> tuple[Header, bytes, bytes]:
    """Split a frame into (header, header_bytes, ciphertext||tag). Raises FrameError."""
    if len(frame) < 2:
        raise FrameError("short frame")
    control, kid = frame[0], frame[1]
    if control >> 6 != VERSION:
        raise FrameError("bad version")
    level = (control >> 4) & 0x03
    if level not in LEVELS:
        raise FrameError("bad level")
    spec = LEVELS[level]
    hlen = 2 + spec.seq_bytes
    if len(frame) < hlen + spec.tag_len:
        raise FrameError("short frame")
    partial = int.from_bytes(frame[2:hlen], "big")
    return Header(level, control & 0x0F, kid, partial), frame[:hlen], frame[hlen:]
