"""EDHOC method 3: byte-exact check against RFC 9529 Section 3 (P-256 trace), X25519 runs,
negative cases, and interoperability with the independent `lakers` implementation."""
import pytest

from protocol import cbor, edhoc
from protocol.edhoc import EdhocError, Initiator, Responder, make_identity, run_handshake


def h(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


# ---- RFC 9529 Section 3 values ------------------------------------------------------
X = h("36 8e c1 f6 9a eb 65 9b a3 7d 5a 8d 45 b2 1b dc 02 99 dc ea a8 ef 23 5f 3c a4 2c e3 53 0f 95 25")
Y = h("e2 f4 12 67 77 20 5e 85 3b 43 7d 6e ac a1 e1 f7 53 cd cc 3e 2c 69 fa 88 4b 0a 1a 64 09 77 e4 18")
SK_R = h("72 cc 47 61 db d4 c7 8f 75 89 31 aa 58 9d 34 8d 1e f8 74 a7 e3 03 ed e2 f1 40 dc f3 e6 aa 4a ac")
SK_I = h("fb 13 ad eb 65 18 ce e5 f8 84 17 66 08 41 14 2e 83 0a 81 fe 33 43 80 a9 53 40 6a 13 05 e8 70 6b")
CRED_R = h("""a2 02 6b 65 78 61 6d 70 6c 65 2e 65 64 75 08 a1 01 a5 01 02 02 41 32
20 01 21 58 20 bb c3 49 60 52 6e a4 d3 2e 94 0c ad 2a 23 41 48 dd c2
17 91 a1 2a fb cb ac 93 62 20 46 dd 44 f0 22 58 20 45 19 e2 57 23 6b
2a 0c e2 02 3f 09 31 f1 f3 86 ca 7a fd a6 4f cd e0 10 8c 22 4c 51 ea
bf 60 72""")
CRED_I = h("""a2 02 77 34 32 2d 35 30 2d 33 31 2d 46 46 2d 45 46 2d 33 37 2d 33 32
2d 33 39 08 a1 01 a5 01 02 02 41 2b 20 01 21 58 20 ac 75 e9 ec e3 e5
0b fc 8e d6 03 99 88 95 22 40 5c 47 bf 16 df 96 66 0a 41 29 8c b4 30
7f 7e b6 22 58 20 6e 5d e6 11 38 8a 4b 8a 82 11 33 4a c7 d3 7e cb 52
a3 87 d2 57 e6 db 3c 2a 93 df 21 ff 3a ff c8""")
M1 = h("""03 82 06 02 58 20 8a f6 f4 30 eb e1 8d 34 18 40 17 a9 a1 1b f5 11 c8
df f8 f8 34 73 0b 96 c1 b7 c8 db ca 2f c3 b6 37""")
M2 = h("""58 2b 41 97 01 d7 f0 0a 26 c2 dc 58 7a 36 dd 75 25 49 f3 37 63 c8 93
42 2c 8e a0 f9 55 a1 3a 4f f5 d5 98 62 a1 ee f9 e0 e7 e1 88 6f cd""")
M3 = h("52 e5 62 09 7b c4 17 dd 59 19 48 5a c7 89 1f fd 90 a9 fc")
M4 = h("48 28 c9 66 b7 ca 30 4f 83")
PRK_OUT = h("2c 71 af c1 a9 33 8a 94 0b b3 52 9c a7 34 b8 86 f3 0d 1a ba 0b 4d c5 1b ee ae ab df ea 9e cb f8")
OSCORE_MASTER_SECRET = h("f9 86 8f 6a 3a ca 78 a0 5d 14 85 b3 50 30 b1 62")


def rfc9529_parties():
    ident_r = make_identity(2, b"\x32", "example.edu", SK_R)
    ident_i = make_identity(2, b"\x2b", "42-50-31-FF-EF-37-32-39", SK_I)
    assert ident_r.credential.cred == CRED_R and ident_i.credential.cred == CRED_I
    trusted = {b"\x32": ident_r.credential, b"\x2b": ident_i.credential}
    i = Initiator(ident_i, trusted, suites=[6, 2], c_i=b"\x37", ephemeral=X)
    r = Responder(ident_r, trusted, suites=[2], c_r=b"\x27", ephemeral=Y)
    return i, r


def test_rfc9529_trace_byte_exact():
    i, r = rfc9529_parties()
    m1 = i.message_1()
    assert m1 == M1
    r.process_message_1(m1)
    m2 = r.message_2()
    assert m2 == M2
    i.process_message_2(m2)
    m3 = i.message_3()
    assert m3 == M3
    r.process_message_3(m3)
    assert i.prk_out == r.prk_out == PRK_OUT
    m4 = r.message_4()
    assert m4 == M4
    i.process_message_4(m4)
    assert i.exporter(0, b"", 16) == OSCORE_MASTER_SECRET          # OSCORE Master Secret


def x25519_pair():
    ident_i = make_identity(0, b"\x01", "robot-1")
    ident_r = make_identity(0, b"\x02", "robot-2")
    trusted = {b"\x01": ident_i.credential, b"\x02": ident_r.credential}
    return Initiator(ident_i, trusted, suites=0), Responder(ident_r, trusted, suites=0), trusted


def test_x25519_handshake_and_message_sizes():
    i, r, _ = x25519_pair()
    si, sr, sizes = run_handshake(i, r)
    assert si == sr and len(si) == 32
    assert sizes == [37, 45, 19]          # 101 bytes total for the ACES-V2 handshake


def test_fresh_secrets_each_handshake():
    s1 = run_handshake(*x25519_pair()[:2])[0]
    s2 = run_handshake(*x25519_pair()[:2])[0]
    assert s1 != s2


def test_untrusted_responder_rejected():
    i, r, trusted = x25519_pair()
    mallory = make_identity(0, b"\x02", "mallory")        # same kid, different key
    r.me = mallory
    r.process_message_1(i.message_1())
    with pytest.raises(EdhocError):
        i.process_message_2(r.message_2())


def test_tampered_message_3_rejected():
    i, r, _ = x25519_pair()
    r.process_message_1(i.message_1())
    i.process_message_2(r.message_2())
    m3 = bytearray(i.message_3())
    m3[-1] ^= 1
    with pytest.raises(EdhocError):
        r.process_message_3(bytes(m3))


def test_unsupported_suite_rejected():
    ident = make_identity(0, b"\x01", "a")
    r = Responder(ident, {}, suites=0)
    with pytest.raises(EdhocError):
        r.process_message_1(cbor.seq(3, 2, b"\x00" * 32) + b"\x37")


# ---- interoperability with lakers (independent Rust implementation, suite 2) ---------
lakers = pytest.importorskip("lakers")


def test_interop_with_lakers_as_initiator():
    """lakers (initiator) <-> this implementation (responder), RFC 9529 credentials."""
    ident_r = make_identity(2, b"\x32", "example.edu", SK_R)
    ident_i = make_identity(2, b"\x2b", "42-50-31-FF-EF-37-32-39", SK_I)
    trusted = {b"\x32": ident_r.credential, b"\x2b": ident_i.credential}
    r = Responder(ident_r, trusted, suites=[2], c_r=b"\x27")

    li = lakers.EdhocInitiator()
    m1 = li.prepare_message_1(c_i=None, ead_1=None)
    r.process_message_1(bytes(m1))
    m2 = r.message_2()
    c_r, id_cred_r, ead_2 = li.parse_message_2(m2)
    valid_cred_r = lakers.credential_check_or_fetch(id_cred_r, lakers.Credential(CRED_R))
    li.verify_message_2(SK_I, lakers.Credential(CRED_I), valid_cred_r)
    m3, i_prk_out = li.prepare_message_3(lakers.CredentialTransfer.ByReference, None)
    r.process_message_3(bytes(m3))
    assert bytes(i_prk_out) == r.prk_out
    li.completed_without_message_4()
    assert bytes(li.edhoc_exporter(0, [], 16)) == r.exporter(0, b"", 16)


def test_interop_with_lakers_as_responder():
    """this implementation (initiator) <-> lakers (responder), RFC 9529 credentials."""
    ident_r = make_identity(2, b"\x32", "example.edu", SK_R)
    ident_i = make_identity(2, b"\x2b", "42-50-31-FF-EF-37-32-39", SK_I)
    trusted = {b"\x32": ident_r.credential, b"\x2b": ident_i.credential}
    i = Initiator(ident_i, trusted, suites=2, c_i=b"\x37")

    lr = lakers.EdhocResponder(SK_R, lakers.Credential(CRED_R))
    lr.process_message_1(i.message_1())
    m2 = lr.prepare_message_2(lakers.CredentialTransfer.ByReference, None, None)
    i.process_message_2(bytes(m2))
    m3 = i.message_3()
    id_cred_i, ead_3 = lr.parse_message_3(m3)
    valid_cred_i = lakers.credential_check_or_fetch(id_cred_i, lakers.Credential(CRED_I))
    r_prk_out = lr.verify_message_3(valid_cred_i)
    assert bytes(r_prk_out) == i.prk_out
    lr.completed_without_message_4()
    assert bytes(lr.edhoc_exporter(0, [], 16)) == i.exporter(0, b"", 16)


def test_edhoc_to_aces_session_end_to_end():
    from protocol import Session
    i, r, _ = x25519_pair()
    si, sr, _ = run_handshake(i, r)
    kid = r.c_r[0]
    a = Session(si, initiator=True, kid=kid, local_id=1, peer_id=2)
    b = Session(sr, initiator=False, kid=kid, local_id=2, peer_id=1)
    assert b.open(a.seal(3, 76, b"takeoff", 0), 0) == (3, 76, b"takeoff")
    assert a.open(b.seal(1, 0, b"hb", 0), 0) == (1, 0, b"hb")
