"""Known-answer tests: Ascon (official ascon-c KATs, CC0) and X25519 (RFC 7748 Sections 5.2, 6.1)."""
import os

import pytest

from protocol import crypto

VEC = os.path.join(os.path.dirname(__file__), "vectors")


def read_kat(name):
    entries, cur = [], {}
    for line in open(os.path.join(VEC, name), encoding="ascii"):
        line = line.strip()
        if not line:
            if cur:
                entries.append(cur)
                cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k.strip()] = bytes.fromhex(v.strip()) if k.strip() != "Count" else int(v)
    if cur:
        entries.append(cur)
    return entries


AEAD = read_kat("LWC_AEAD_KAT_128_128.txt")
XOF = read_kat("LWC_XOF_KAT_128_512.txt")
CXOF = read_kat("LWC_CXOF_KAT_128_512.txt")


def test_kat_counts():
    assert len(AEAD) == 1089 and len(XOF) == 1025 and len(CXOF) > 1000


@pytest.mark.parametrize("v", AEAD[::8] + AEAD[-1:], ids=lambda v: f"aead{v['Count']}")
def test_ascon_aead128_kat(v):
    ct = crypto.aead_encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"])
    assert ct == v["CT"]
    assert crypto.aead_decrypt(v["Key"], v["Nonce"], v["AD"], v["CT"]) == v["PT"]


def test_ascon_aead128_all_vectors():
    for v in AEAD:
        assert crypto.aead_encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"]) == v["CT"], v["Count"]


def test_ascon_xof128_kat():
    for v in XOF[::16]:
        assert crypto.xof(v["Msg"], 64) == v["MD"], v["Count"]


def test_ascon_cxof128_kat():
    for v in CXOF[::64]:
        assert crypto.cxof(v["Msg"], 64, v["Z"]) == v["MD"], v["Count"]


def test_truncated_tag_and_tamper():
    v = AEAD[100]
    full = crypto.aead_encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"])
    short = crypto.aead_encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"], tag_len=8)
    assert short == full[:-8]
    assert crypto.aead_decrypt(v["Key"], v["Nonce"], v["AD"], short, tag_len=8) == v["PT"]
    bad = bytearray(short)
    bad[-1] ^= 1
    assert crypto.aead_decrypt(v["Key"], v["Nonce"], v["AD"], bytes(bad), tag_len=8) is None
    assert crypto.aead_decrypt(v["Key"], v["Nonce"], v["AD"] + b"x", short, tag_len=8) is None


def test_x25519_rfc7748_scalar_mult():
    kp = crypto.X25519KeyPair.from_private_bytes(
        bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
    out = kp.exchange(bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
    assert out.hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"


def test_x25519_rfc7748_diffie_hellman():
    a = crypto.X25519KeyPair.from_private_bytes(
        bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    b = crypto.X25519KeyPair.from_private_bytes(
        bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
    assert a.public.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert b.public.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert a.exchange(b.public).hex() == k == b.exchange(a.public).hex()
