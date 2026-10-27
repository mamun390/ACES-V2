"""Link session: per-level sealing and opening of ACES-V2 frames (proposal Sections 4.3-4.4, 4.9).

One Session protects one direction pair between two robots and is created from the
secret of a completed handshake. A new Level-3 handshake creates a new Session.
Levels 1-2 rotate keys in place every rekey interval (one-way update, old keys erased).
"""
from collections import Counter
from dataclasses import dataclass, field

from . import policy
from . import constants
from .constants import FLAG_KEY_PHASE, LEVELS
from .crypto import aead_decrypt, aead_encrypt
from .framing import FrameError, encode_header, parse
from .kdf import TrafficKeys, derive_traffic_keys, make_nonce, update_secret
from .replay import ReplayWindow, reconstruct


class RejectError(Exception):
    """Frame rejected. `reason` is one of: parse, unknown_kid, replay, auth, policy, key_exhausted."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class _LevelState:
    level: int
    direction: int
    secret: bytes
    started: float
    epoch: int = 0
    seq: int = 0
    failures: int = 0          # AEAD verification failures under the current key
    keys: TrafficKeys = None
    window: ReplayWindow = field(default_factory=ReplayWindow)

    def __post_init__(self):
        self.keys = derive_traffic_keys(self.secret, self.level, self.direction, self.epoch)

    @property
    def phase(self) -> int:
        return self.epoch & 1

    def advance(self, now: float) -> None:
        self.secret = update_secret(self.secret)   # previous secret is dropped here
        self.epoch += 1
        self.seq = 0
        self.failures = 0
        self.started = now
        self.keys = derive_traffic_keys(self.secret, self.level, self.direction, self.epoch)
        self.window = ReplayWindow()

    def peek_next(self) -> tuple[TrafficKeys, bytes]:
        nxt = update_secret(self.secret)
        return derive_traffic_keys(nxt, self.level, self.direction, self.epoch + 1), nxt


class Session:
    def __init__(self, secret: bytes, initiator: bool, kid: int, local_id: int, peer_id: int, now: float = 0.0):
        self.kid = kid
        self.local_id, self.peer_id = local_id, peer_id
        tx_dir, rx_dir = (0, 1) if initiator else (1, 0)
        self.created = now
        self.tx = {l: _LevelState(l, tx_dir, self._level_secret(secret, l), now) for l in LEVELS}
        self.rx = {l: _LevelState(l, rx_dir, self._level_secret(secret, l), now) for l in LEVELS}
        self.stats = Counter()

    @staticmethod
    def _level_secret(secret: bytes, level: int) -> bytes:
        return secret + bytes([level])

    def needs_handshake(self, now: float) -> bool:
        """A new handshake is due after T3 (Level-3 freshness) or when a receive key reached the
        SP 800-232 decryption-failure limit."""
        exhausted = any(st.failures >= constants.MAX_DECRYPT_FAILURES for st in self.rx.values())
        return exhausted or now - self.created >= LEVELS[3].rekey_s

    # ------------------------------------------------------------------ send
    def seal(self, level: int, msg_type: int, body: bytes, now: float) -> bytes:
        if not policy.receiver_accepts(level, msg_type):
            raise ValueError(f"level {level} below MinLevel for message type {msg_type}")
        st = self.tx[level]
        spec = LEVELS[level]
        if level < 3 and (now - st.started >= spec.rekey_s or st.seq >= spec.max_messages):
            st.advance(now)
        header = encode_header(level, st.phase * FLAG_KEY_PHASE, self.kid, st.seq)
        ad = header.encode()
        nonce = make_nonce(st.keys.iv, self.local_id, st.seq)
        frame = ad + aead_encrypt(st.keys.key, nonce, ad, bytes([msg_type]) + body, spec.tag_len)
        st.seq += 1
        self.stats[f"tx_L{level}"] += 1
        return frame

    # --------------------------------------------------------------- receive
    def open(self, frame: bytes, now: float) -> tuple[int, int, bytes]:
        """Return (level, msg_type, body) or raise RejectError."""
        try:
            header, ad, data = parse(frame)
        except FrameError:
            return self._reject("parse")
        if header.kid != self.kid:                      # early rejection, no AEAD work
            return self._reject("unknown_kid")
        st = self.rx[header.level]
        spec = LEVELS[header.level]
        next_epoch = header.level < 3 and (header.flags & FLAG_KEY_PHASE) != st.phase
        highest = -1 if next_epoch else st.window.highest
        seq = reconstruct(header.partial_seq, 8 * spec.seq_bytes, highest)
        if not next_epoch and not st.window.check(seq):  # early rejection, no AEAD work
            return self._reject("replay")

        if st.failures >= constants.MAX_DECRYPT_FAILURES:  # SP 800-232 R5: key must be replaced
            return self._reject("key_exhausted")
        if next_epoch:
            keys, new_secret = st.peek_next()
        else:
            keys = st.keys
        plaintext = aead_decrypt(keys.key, make_nonce(keys.iv, self.peer_id, seq), ad, data, spec.tag_len)
        if plaintext is None or len(plaintext) < 1:
            st.failures += 1
            return self._reject("auth")
        if next_epoch:                                   # authenticated: move to the new epoch
            st.secret, st.epoch, st.keys, st.window, st.started = new_secret, st.epoch + 1, keys, ReplayWindow(), now
            st.failures = 0
        st.window.record(seq)
        msg_type = plaintext[0]
        if not policy.receiver_accepts(header.level, msg_type):
            return self._reject("policy")
        self.stats[f"rx_L{header.level}"] += 1
        return header.level, msg_type, plaintext[1:]

    def _reject(self, reason: str):
        self.stats[f"reject_{reason}"] += 1
        raise RejectError(reason)
