"""Frame format, downgrade resistance, replay protection, loss tolerance and key update."""
import os
import random

import pytest

from protocol import LEVELS, RejectError, Session
from protocol.constants import FLAG_KEY_PHASE

HEARTBEAT, POSITION, COMMAND = 0, 32, 76


def pair(now=0.0):
    secret = os.urandom(32)
    a = Session(secret, initiator=True, kid=7, local_id=1, peer_id=2, now=now)
    b = Session(secret, initiator=False, kid=7, local_id=2, peer_id=1, now=now)
    return a, b


@pytest.mark.parametrize("level,overhead", [(3, 22), (2, 21), (1, 12)])
def test_overhead_matches_proposal(level, overhead):
    a, b = pair()
    assert LEVELS[level].overhead == overhead
    body = b"x" * 31
    frame = a.seal(level, HEARTBEAT, body, 0)
    assert len(frame) == overhead + 1 + len(body)   # +1 = message-type byte
    assert b.open(frame, 0) == (level, HEARTBEAT, body)


def test_both_directions():
    a, b = pair()
    assert b.open(a.seal(2, POSITION, b"p", 0), 0)[2] == b"p"
    assert a.open(b.seal(2, POSITION, b"q", 0), 0)[2] == b"q"


def test_sender_refuses_critical_below_level3():
    a, _ = pair()
    with pytest.raises(ValueError):
        a.seal(2, COMMAND, b"arm", 0)


@pytest.mark.parametrize("new_level", [1, 2])
def test_level_bits_rewritten_by_attacker_is_rejected(new_level):
    a, b = pair()
    frame = bytearray(a.seal(3, COMMAND, b"takeoff", 0))
    frame[0] = (frame[0] & 0xCF) | (new_level << 4)
    with pytest.raises(RejectError) as e:
        b.open(bytes(frame), 0)
    assert e.value.reason in ("auth", "parse")


def test_forged_low_level_critical_frame_rejected_by_policy():
    """Even a validly authenticated Level-1 frame carrying a critical type is refused."""
    a, b = pair()
    from protocol import framing, kdf, crypto
    st = a.tx[1]
    hdr = framing.encode_header(1, 0, a.kid, st.seq).encode()
    nonce = kdf.make_nonce(st.keys.iv, a.local_id, st.seq)
    frame = hdr + crypto.aead_encrypt(st.keys.key, nonce, hdr, bytes([COMMAND]) + b"land", 8)
    with pytest.raises(RejectError) as e:
        b.open(frame, 0)
    assert e.value.reason == "policy"


def test_bit_flips_rejected():
    a, b = pair()
    frame = a.seal(2, POSITION, b"payload", 0)
    for i in range(len(frame)):
        bad = bytearray(frame)
        bad[i] ^= 0x01
        with pytest.raises(RejectError):
            b.open(bytes(bad), 0)


def test_replay_rejected_before_aead():
    a, b = pair()
    frame = a.seal(2, POSITION, b"p", 0)
    b.open(frame, 0)
    with pytest.raises(RejectError) as e:
        b.open(frame, 0)
    assert e.value.reason == "replay"


def test_unknown_kid_rejected_early():
    a, b = pair()
    frame = bytearray(a.seal(2, POSITION, b"p", 0))
    frame[1] ^= 0xFF
    with pytest.raises(RejectError) as e:
        b.open(bytes(frame), 0)
    assert e.value.reason == "unknown_kid"


@pytest.mark.parametrize("level", [1, 2, 3])
def test_survives_40_percent_loss_and_reordering(level):
    rng = random.Random(1)
    a, b = pair()
    frames = [a.seal(level, HEARTBEAT, i.to_bytes(4, "big"), 0) for i in range(3000)]
    kept = [f for f in frames if rng.random() > 0.4]
    for i in range(0, len(kept) - 1, 7):               # local reordering
        kept[i], kept[i + 1] = kept[i + 1], kept[i]
    got = [int.from_bytes(b.open(f, 0)[2], "big") for f in kept]
    assert len(got) == len(kept) and len(set(got)) == len(got)


def test_sequence_wraps_partial_field_level1():
    a, b = pair()
    for i in range(70000):                              # > 2^16: partial seq wraps
        f = a.seal(1, HEARTBEAT, b"", 0)
        if i % 50 == 0 or i > 69990:
            b.open(f, 0)
    assert b.rx[1].window.highest == 69999


def test_key_update_level2_with_loss_of_first_new_frame():
    a, b = pair()
    b.open(a.seal(2, POSITION, b"old", 0), 0)
    a.seal(2, POSITION, b"lost", LEVELS[2].rekey_s + 1)  # first frame of new epoch is lost
    f = a.seal(2, POSITION, b"new", LEVELS[2].rekey_s + 2)
    assert f[0] & FLAG_KEY_PHASE == 1
    assert b.open(f, LEVELS[2].rekey_s + 2)[2] == b"new"
    assert b.rx[2].epoch == 1


def test_level3_needs_new_handshake_after_t3():
    a, _ = pair(now=0)
    assert not a.needs_handshake(LEVELS[3].rekey_s - 1)
    assert a.needs_handshake(LEVELS[3].rekey_s)


def test_decryption_failure_limit_forces_rekey(monkeypatch):
    """NIST SP 800-232 R5: after the failure limit the key is no longer used for decryption."""
    from protocol import constants
    monkeypatch.setattr(constants, "MAX_DECRYPT_FAILURES", 3)
    a, b = pair()
    good = a.seal(1, HEARTBEAT, b"x", 0)
    for _ in range(3):
        bad = bytearray(a.seal(1, HEARTBEAT, b"y", 0))
        bad[-1] ^= 1
        with pytest.raises(RejectError) as e:
            b.open(bytes(bad), 0)
        assert e.value.reason == "auth"
    with pytest.raises(RejectError) as e:
        b.open(good, 0)
    assert e.value.reason == "key_exhausted"
    assert b.needs_handshake(0)
