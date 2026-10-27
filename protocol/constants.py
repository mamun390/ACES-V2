"""Protocol constants for ACES-V2 (proposal Sections 4.2-4.3)."""
from dataclasses import dataclass

VERSION = 1


@dataclass(frozen=True)
class LevelSpec:
    level: int
    seq_bytes: int      # partial sequence number sent on air
    tag_len: int        # AEAD tag bytes sent on air
    rekey_s: float      # key freshness interval (L3: new handshake, L2/L1: key update)
    max_messages: int   # messages per key before a forced key update

    @property
    def overhead(self) -> int:
        """Security overhead per frame: control byte + key ID + partial seq + tag."""
        return 1 + 1 + self.seq_bytes + self.tag_len


LEVELS = {
    3: LevelSpec(3, seq_bytes=4, tag_len=16, rekey_s=60.0, max_messages=2**32),
    2: LevelSpec(2, seq_bytes=3, tag_len=16, rekey_s=600.0, max_messages=2**24),
    1: LevelSpec(1, seq_bytes=2, tag_len=8, rekey_s=3600.0, max_messages=2**20),
}

REPLAY_WINDOW = 64
MAX_DECRYPT_FAILURES = 2**32   # NIST SP 800-232 R5: decryption failures per key (64-128-bit tags)
FLAG_KEY_PHASE = 0x01  # flags bit 0: key phase (flips on each L1/L2 key update)
