"""S3: downgrade and forgery attacks against the Python implementation (protocol/session.py).

Unlike S1-S11 this is not a network simulation: an attacker who controls the channel and
knows the sender's Level-1 key (pessimistic: 64-bit tags or a shared group key) attacks a
real receiver Session, N times per attack:

  relabel_critical_to_L1  capture a Level-3 critical frame, rewrite it into Level-1 format
                          (level bits, 2-byte sequence field, tag truncated to 8 bytes)
  relabel_critical_to_L2  same, into Level-2 format
  relabel_coord_to_L1     capture a Level-2 coordination frame, rewrite it into Level-1 format
  forge_critical_L1       seal a critical command with the leaked Level-1 key
  forge_critical_L3       seal a critical command at Level 3 with the leaked Level-1 key
  replay_critical         re-send already accepted Level-3 critical frames
  blind_tag_L1            Level-1 critical frame with a random 8-byte tag (no key)

Receivers:
  ACES-V2                full implementation
  no receiver policy     protocol.policy.receiver_accepts replaced by "always true"
  no level binding       constructed variant: one key for all levels; associated data is the key
                         ID and full sequence number only (receiver otherwise identical, policy kept)
  no binding, no policy  both defences removed

Writes results/summary/S3_downgrade.csv. Run: python results/downgrade_attack.py
"""
import contextlib
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol import RejectError, Session, framing, kdf, policy  # noqa: E402
from protocol.constants import LEVELS  # noqa: E402
from protocol.crypto import aead_decrypt, aead_encrypt  # noqa: E402
from protocol.replay import ReplayWindow, reconstruct  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
N = 500
CRIT, COORD = 76, 32


# ------------------------------------------------------------------ constructed "no level binding" link
class NoBindingLink:
    """One key for all levels; associated data = key ID + full 64-bit sequence number, so it does
    not depend on the level or on the level-specific width of the sequence field."""

    def __init__(self, secret, direction=0):
        self.keys = kdf.derive_traffic_keys(secret, 3, direction)
        self.seq = {1: 0, 2: 0, 3: 0}
        self.window = {l: ReplayWindow() for l in LEVELS}
        self.kid = 7

    def ad(self, seq):
        return bytes([self.kid]) + seq.to_bytes(8, "big")

    def seal(self, level, msg_type, body):
        s = self.seq[level]
        self.seq[level] += 1
        hdr = framing.encode_header(level, 0, self.kid, s).encode()
        nonce = kdf.make_nonce(self.keys.iv, 1, s)
        return hdr + aead_encrypt(self.keys.key, nonce, self.ad(s), bytes([msg_type]) + body, LEVELS[level].tag_len)

    def open(self, frame):
        header, hdr, data = framing.parse(frame)
        spec = LEVELS[header.level]
        win = self.window[header.level]
        seq = reconstruct(header.partial_seq, 8 * spec.seq_bytes, win.highest)
        if not win.check(seq):
            raise RejectError("replay")
        pt = aead_decrypt(self.keys.key, kdf.make_nonce(self.keys.iv, 1, seq), self.ad(seq), data, spec.tag_len)
        if pt is None:
            raise RejectError("auth")
        win.record(seq)
        if not policy.receiver_accepts(header.level, pt[0]):
            raise RejectError("policy")
        return header.level, pt[0], pt[1:]


# ------------------------------------------------------------------ helpers
def relabel(frame, new_level):
    """Rewrite a captured frame into the format of another level (attacker transformation)."""
    header, _, data = framing.parse(frame)
    old_tag = LEVELS[header.level].tag_len
    ct, tag = data[:-old_tag], data[-old_tag:]
    new_tag = LEVELS[new_level].tag_len
    tag = tag[:new_tag] if new_tag <= len(tag) else tag + bytes(new_tag - len(tag))
    hdr = framing.encode_header(new_level, header.flags, header.kid, header.partial_seq).encode()
    return hdr + ct + tag


@contextlib.contextmanager
def receiver_policy_disabled():
    original = policy.receiver_accepts
    policy.receiver_accepts = lambda level, msg_type: True
    try:
        yield
    finally:
        policy.receiver_accepts = original


def aces_pair(secret):
    a = Session(secret, initiator=True, kid=7, local_id=1, peer_id=2)
    b = Session(secret, initiator=False, kid=7, local_id=2, peer_id=1)
    return a, b


def forge_with_key(keys, level, seq, msg_type, kid=7, ad_fn=None):
    hdr = framing.encode_header(level, 0, kid, seq).encode()
    ad = ad_fn(seq) if ad_fn else hdr
    nonce = kdf.make_nonce(keys.iv, 1, seq)
    return hdr + aead_encrypt(keys.key, nonce, ad, bytes([msg_type]) + b"LAND", LEVELS[level].tag_len)


def attempt(receiver_open, frame):
    try:
        level, t, _ = receiver_open(frame)
        return True, level, t
    except (RejectError, framing.FrameError):
        return False, None, None


# ------------------------------------------------------------------ attacks
def run_variant(variant, rng):
    results = {}

    def new_link():
        secret = rng.bytes(32)
        if variant in ("no level binding", "no binding, no policy"):
            link = NoBindingLink(secret)
            return link.seal, link.open, link.keys, link.ad
        a, b = aces_pair(secret)
        return (lambda l, t, body: a.seal(l, t, body, 0)), (lambda f: b.open(f, 0)), a.tx[1].keys, None

    def count(name, frames_fn):
        acc = acc_crit_low = 0
        seal, open_, l1_keys, ad_fn = new_link()
        for k in range(N):
            for frame in frames_fn(k, seal, open_, l1_keys, ad_fn):
                ok, level, t = attempt(open_, frame)
                acc += ok
                acc_crit_low += ok and t == CRIT and level < 3
        results[name] = (acc, acc_crit_low)

    count("relabel_critical_to_L1", lambda k, s, o, keys, ad: [relabel(s(3, CRIT, b"ARM%d" % k), 1)])
    count("relabel_critical_to_L2", lambda k, s, o, keys, ad: [relabel(s(3, CRIT, b"ARM%d" % k), 2)])
    count("relabel_coord_to_L1", lambda k, s, o, keys, ad: [relabel(s(2, COORD, b"POS%d" % k), 1)])
    count("forge_critical_L1", lambda k, s, o, keys, ad: [forge_with_key(keys, 1, 10_000 + k, CRIT, ad_fn=ad)])
    count("forge_critical_L3", lambda k, s, o, keys, ad: [forge_with_key(keys, 3, 10_000 + k, CRIT, ad_fn=ad)])

    def replay(k, s, o, keys, ad):
        f = s(3, CRIT, b"ARM%d" % k)
        o(f)                                      # legitimate delivery
        return [f]                                # attacker replays it
    count("replay_critical", replay)
    count("blind_tag_L1", lambda k, s, o, keys, ad: [framing.encode_header(1, 0, 7, 20_000 + k).encode()
                                                    + bytes([CRIT]) + b"LAND" + rng.bytes(8)])
    return results


def main():
    rows = []
    for variant in ("ACES-V2", "no receiver policy", "no level binding", "no binding, no policy"):
        rng = np.random.default_rng(42)
        ctx = receiver_policy_disabled() if "policy" in variant else contextlib.nullcontext()
        with ctx:
            res = run_variant(variant, rng)
        for attack, (acc, crit_low) in res.items():
            rows.append({"variant": variant, "attack": attack, "attempts": N, "accepted": acc,
                         "critical_accepted_below_L3": crit_low})
    df = pd.DataFrame(rows)
    os.makedirs(os.path.join(HERE, "summary"), exist_ok=True)
    df.to_csv(os.path.join(HERE, "summary", "S3_downgrade.csv"), index=False)
    print(df.pivot(index="attack", columns="variant", values="accepted").to_string())


if __name__ == "__main__":
    main()
