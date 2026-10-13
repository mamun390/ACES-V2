"""EDHOC, RFC 9528, authentication method 3 (static DH for both parties).

Supported cipher suites (both: AES-CCM-16-64-128, SHA-256, EDHOC MAC length 8):
  0: X25519   (used by ACES-V2)
  2: P-256    (used to check this code byte-for-byte against the RFC 9529 Section 3 trace)
Credentials are CWT Claims Sets (CCS) identified by a one-byte 'kid'.
Connection identifiers and kids must be one byte with a one-byte CBOR integer encoding
(0x00-0x17 or 0x20-0x37), which keeps every message at its minimum size.

After message_3, both sides hold PRK_out; ACES-V2 derives its session secret with
EDHOC_Exporter (see aces_session_secret).
"""
import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from . import cbor

METHOD = 3
MAC_LEN = 8
KEY_LEN = 16
IV_LEN = 13
HASH_LEN = 32
ACES_EXPORTER_LABEL = 32833      # private-use exporter label (check RFC 9528 Section 10.1 registry)
ACES_EXPORTER_CONTEXT = b"ACES-V2"


class EdhocError(Exception):
    pass


# ----------------------------------------------------------------------------- curves
class _X25519:
    @staticmethod
    def generate(raw: bytes | None = None):
        sk = x25519.X25519PrivateKey.from_private_bytes(raw) if raw else x25519.X25519PrivateKey.generate()
        return sk, sk.public_key().public_bytes_raw()

    @staticmethod
    def dh(sk, peer: bytes) -> bytes:
        return sk.exchange(x25519.X25519PublicKey.from_public_bytes(peer))


class _P256:
    @staticmethod
    def generate(raw: bytes | None = None):
        if raw:
            sk = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())
        else:
            sk = ec.generate_private_key(ec.SECP256R1())
        return sk, sk.public_key().public_numbers().x.to_bytes(32, "big")

    @staticmethod
    def dh(sk, peer_x: bytes) -> bytes:
        # Only the x-coordinate is sent; either y gives the same shared x-coordinate.
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x02" + peer_x)
        return sk.exchange(ec.ECDH(), peer)


SUITES = {0: _X25519, 2: _P256}


# ----------------------------------------------------------------------------- helpers
def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def kdf(prk: bytes, label: int, context: bytes, length: int) -> bytes:
    """EDHOC_KDF = HKDF-Expand(PRK, info = (label, context, length), length)."""
    info = cbor.seq(label, context, length)
    return HKDFExpand(hashes.SHA256(), length, info).derive(prk)


def encode_id(b: bytes) -> bytes:
    """Connection identifier / kid as in RFC 9528 Section 3.3.2."""
    if len(b) == 1 and (b[0] <= 0x17 or 0x20 <= b[0] <= 0x37):
        return b
    return cbor.enc(b)


def decode_id(data: bytes, pos: int) -> tuple[bytes, int]:
    value, new = cbor.dec(data, pos)
    if isinstance(value, int):
        return data[pos:new], new
    if isinstance(value, bytes):
        return value, new
    raise EdhocError("bad identifier")


def ccs_credential(sub: str, kid: bytes, suite: int, public: bytes, public_y: bytes | None = None) -> bytes:
    """Build a CCS credential (RFC 9528 Section 3.5.2) for a raw public key."""
    if suite == 0:
        key = {1: 1, 2: kid, -1: 4, -2: public}                       # OKP, X25519
    else:
        key = {1: 2, 2: kid, -1: 1, -2: public, -3: public_y}         # EC2, P-256
    return cbor.enc({2: sub, 8: {1: key}})


@dataclass(frozen=True)
class Credential:
    kid: bytes
    cred: bytes          # CCS bytes (CRED_x)
    public: bytes        # static DH public key (x-coordinate for P-256)


@dataclass
class Identity:
    credential: Credential
    private: object      # curve private key object


def make_identity(suite: int, kid: bytes, sub: str, raw_private: bytes | None = None) -> Identity:
    sk, pub = SUITES[suite].generate(raw_private)
    y = None
    if suite == 2:
        y = sk.public_key().public_numbers().y.to_bytes(32, "big")
    return Identity(Credential(kid, ccs_credential(sub, kid, suite, pub, y), pub), sk)


def _encrypt0_ad(th: bytes) -> bytes:
    return cbor.enc(["Encrypt0", b"", th])


# ----------------------------------------------------------------------------- parties
class _Party:
    def __init__(self, identity: Identity, trusted: dict[bytes, Credential], suite: int):
        if suite not in SUITES:
            raise EdhocError("unsupported cipher suite")
        self.me = identity
        self.trusted = trusted
        self.suite = suite
        self.curve = SUITES[suite]
        self.prk_out = None
        self.peer = None

    def exporter(self, label: int, context: bytes, length: int) -> bytes:
        if self.prk_out is None:
            raise EdhocError("handshake not complete")
        prk_exporter = kdf(self.prk_out, 10, b"", HASH_LEN)
        return kdf(prk_exporter, label, context, length)

    def _lookup(self, kid: bytes) -> Credential:
        cred = self.trusted.get(kid)
        if cred is None:
            raise EdhocError("unknown credential")
        return cred


class Initiator(_Party):
    def __init__(self, identity, trusted, suites: list[int] | int = 0, c_i: bytes = b"\x37",
                 ephemeral: bytes | None = None):
        suites = [suites] if isinstance(suites, int) else list(suites)
        super().__init__(identity, trusted, suites[-1])
        self.suites_i = suites
        self.c_i = c_i
        self._x, self.g_x = self.curve.generate(ephemeral)

    def message_1(self) -> bytes:
        suites = self.suites_i[0] if len(self.suites_i) == 1 else self.suites_i
        self.m1 = cbor.seq(METHOD, suites, self.g_x) + encode_id(self.c_i)
        return self.m1

    def process_message_2(self, m2: bytes) -> None:
        data, end = cbor.dec(m2)
        if not isinstance(data, bytes) or end != len(m2) or len(data) <= 32:
            raise EdhocError("malformed message_2")
        g_y, ct2 = data[:32], data[32:]
        self.g_y = g_y
        th2 = H(cbor.enc(g_y) + cbor.enc(H(self.m1)))
        prk_2e = extract(th2, self.curve.dh(self._x, g_y))
        pt2 = bytes(a ^ b for a, b in zip(ct2, kdf(prk_2e, 0, th2, len(ct2))))
        c_r, pos = decode_id(pt2, 0)
        kid_r, pos = decode_id(pt2, pos)
        mac2, pos = cbor.dec(pt2, pos)
        if pos != len(pt2) or not isinstance(mac2, bytes):
            raise EdhocError("malformed PLAINTEXT_2")
        cred_r = self._lookup(kid_r)
        salt_3e2m = kdf(prk_2e, 1, th2, HASH_LEN)
        self.prk_3e2m = extract(salt_3e2m, self.curve.dh(self._x, cred_r.public))
        context2 = encode_id(c_r) + cbor.enc({4: kid_r}) + cbor.enc(th2) + cred_r.cred
        if not hmac.compare_digest(kdf(self.prk_3e2m, 2, context2, MAC_LEN), mac2):
            raise EdhocError("MAC_2 verification failed")
        self.c_r, self.peer = c_r, cred_r
        self.th3 = H(cbor.enc(th2) + pt2 + cred_r.cred)

    def message_3(self) -> bytes:
        cred_i = self.me.credential
        salt_4e3m = kdf(self.prk_3e2m, 5, self.th3, HASH_LEN)
        self.prk_4e3m = extract(salt_4e3m, self.curve.dh(self.me.private, self.g_y))
        context3 = cbor.enc({4: cred_i.kid}) + cbor.enc(self.th3) + cred_i.cred
        mac3 = kdf(self.prk_4e3m, 6, context3, MAC_LEN)
        pt3 = encode_id(cred_i.kid) + cbor.enc(mac3)
        k3, iv3 = kdf(self.prk_3e2m, 3, self.th3, KEY_LEN), kdf(self.prk_3e2m, 4, self.th3, IV_LEN)
        ct3 = AESCCM(k3, tag_length=8).encrypt(iv3, pt3, _encrypt0_ad(self.th3))
        self.th4 = H(cbor.enc(self.th3) + pt3 + cred_i.cred)
        self.prk_out = kdf(self.prk_4e3m, 7, self.th4, HASH_LEN)
        return cbor.enc(ct3)

    def process_message_4(self, m4: bytes) -> None:
        ct4, end = cbor.dec(m4)
        k4, iv4 = kdf(self.prk_4e3m, 8, self.th4, KEY_LEN), kdf(self.prk_4e3m, 9, self.th4, IV_LEN)
        try:
            AESCCM(k4, tag_length=8).decrypt(iv4, ct4, _encrypt0_ad(self.th4))
        except Exception as e:
            raise EdhocError("message_4 verification failed") from e


class Responder(_Party):
    def __init__(self, identity, trusted, suites: list[int] | int = 0, c_r: bytes = b"\x27",
                 ephemeral: bytes | None = None):
        supported = [suites] if isinstance(suites, int) else list(suites)
        super().__init__(identity, trusted, supported[0])
        self.supported = supported
        self.c_r = c_r
        self._ephemeral = ephemeral

    def process_message_1(self, m1: bytes) -> None:
        method, pos = cbor.dec(m1, 0)
        suites, pos = cbor.dec(m1, pos)
        g_x, pos = cbor.dec(m1, pos)
        self.c_i, pos = decode_id(m1, pos)
        if method != METHOD:
            raise EdhocError("unsupported method")
        selected = suites if isinstance(suites, int) else suites[-1]
        if selected not in self.supported or selected not in SUITES:
            raise EdhocError("cipher suite not supported")
        self.suite, self.curve = selected, SUITES[selected]
        self.m1, self.g_x = m1, g_x
        self._y, self.g_y = self.curve.generate(self._ephemeral)

    def message_2(self) -> bytes:
        cred_r = self.me.credential
        self.th2 = H(cbor.enc(self.g_y) + cbor.enc(H(self.m1)))
        prk_2e = extract(self.th2, self.curve.dh(self._y, self.g_x))
        salt_3e2m = kdf(prk_2e, 1, self.th2, HASH_LEN)
        self.prk_3e2m = extract(salt_3e2m, self.curve.dh(self.me.private, self.g_x))
        context2 = encode_id(self.c_r) + cbor.enc({4: cred_r.kid}) + cbor.enc(self.th2) + cred_r.cred
        mac2 = kdf(self.prk_3e2m, 2, context2, MAC_LEN)
        pt2 = encode_id(self.c_r) + encode_id(cred_r.kid) + cbor.enc(mac2)
        ct2 = bytes(a ^ b for a, b in zip(pt2, kdf(prk_2e, 0, self.th2, len(pt2))))
        self.th3 = H(cbor.enc(self.th2) + pt2 + cred_r.cred)
        return cbor.enc(self.g_y + ct2)

    def process_message_3(self, m3: bytes) -> None:
        ct3, end = cbor.dec(m3)
        if not isinstance(ct3, bytes) or end != len(m3):
            raise EdhocError("malformed message_3")
        k3, iv3 = kdf(self.prk_3e2m, 3, self.th3, KEY_LEN), kdf(self.prk_3e2m, 4, self.th3, IV_LEN)
        try:
            pt3 = AESCCM(k3, tag_length=8).decrypt(iv3, ct3, _encrypt0_ad(self.th3))
        except Exception as e:
            raise EdhocError("message_3 decryption failed") from e
        kid_i, pos = decode_id(pt3, 0)
        mac3, pos = cbor.dec(pt3, pos)
        cred_i = self._lookup(kid_i)
        salt_4e3m = kdf(self.prk_3e2m, 5, self.th3, HASH_LEN)
        self.prk_4e3m = extract(salt_4e3m, self.curve.dh(self._y, cred_i.public))
        context3 = cbor.enc({4: kid_i}) + cbor.enc(self.th3) + cred_i.cred
        if not hmac.compare_digest(kdf(self.prk_4e3m, 6, context3, MAC_LEN), mac3):
            raise EdhocError("MAC_3 verification failed")
        self.peer = cred_i
        self.th4 = H(cbor.enc(self.th3) + pt3 + cred_i.cred)
        self.prk_out = kdf(self.prk_4e3m, 7, self.th4, HASH_LEN)

    def message_4(self) -> bytes:
        k4, iv4 = kdf(self.prk_4e3m, 8, self.th4, KEY_LEN), kdf(self.prk_4e3m, 9, self.th4, IV_LEN)
        return cbor.enc(AESCCM(k4, tag_length=8).encrypt(iv4, b"", _encrypt0_ad(self.th4)))


# ----------------------------------------------------------------------------- ACES-V2 glue
def aces_session_secret(party: _Party) -> bytes:
    """32-byte ACES-V2 session secret from a completed EDHOC handshake."""
    return party.exporter(ACES_EXPORTER_LABEL, ACES_EXPORTER_CONTEXT, 32)


def run_handshake(initiator: Initiator, responder: Responder) -> tuple[bytes, bytes, list[int]]:
    """Run messages 1-3 in memory; return (initiator secret, responder secret, message sizes)."""
    m1 = initiator.message_1()
    responder.process_message_1(m1)
    m2 = responder.message_2()
    initiator.process_message_2(m2)
    m3 = initiator.message_3()
    responder.process_message_3(m3)
    return aces_session_secret(initiator), aces_session_secret(responder), [len(m1), len(m2), len(m3)]


def random_connection_id() -> bytes:
    """Random one-byte identifier with a one-byte CBOR encoding."""
    b = os.urandom(1)[0] % 48
    return bytes([b if b < 24 else b + 8])
