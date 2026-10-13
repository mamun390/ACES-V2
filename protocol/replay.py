"""Sequence-number reconstruction and sliding replay window (proposal Section 4.9)."""
from .constants import REPLAY_WINDOW


def reconstruct(partial: int, partial_bits: int, highest: int) -> int:
    """Recover the full sequence number closest to highest+1 (RFC 9000, Appendix A.3)."""
    expected = highest + 1
    win = 1 << partial_bits
    half = win // 2
    candidate = (expected & ~(win - 1)) | partial
    if candidate <= expected - half and candidate < (1 << 62) - win:
        return candidate + win
    if candidate > expected + half and candidate >= win:
        return candidate - win
    return candidate


class ReplayWindow:
    """Accepts each sequence number at most once; rejects numbers older than the window."""

    def __init__(self, size: int = REPLAY_WINDOW):
        self.size = size
        self.highest = -1
        self.bitmap = 0  # bit i set => (highest - i) seen

    def check(self, seq: int) -> bool:
        """True if seq is new and inside the window (does not record it)."""
        if seq > self.highest:
            return True
        offset = self.highest - seq
        return offset < self.size and not (self.bitmap >> offset) & 1

    def record(self, seq: int) -> None:
        """Record seq; call only after successful authentication."""
        if seq > self.highest:
            shift = seq - self.highest
            self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.size) - 1)
            self.highest = seq
        else:
            self.bitmap |= 1 << (self.highest - seq)
