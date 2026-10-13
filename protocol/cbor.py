"""Minimal deterministic CBOR (RFC 8949) for EDHOC: ints, byte/text strings, arrays, maps.

Maps keep insertion order, as required to reproduce the credential encodings in RFC 9529.
"""


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("integer too large")


def enc(obj) -> bytes:
    if isinstance(obj, bool):
        raise TypeError("bool not supported")
    if isinstance(obj, int):
        return _head(0, obj) if obj >= 0 else _head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        return _head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(obj, list):
        return _head(4, len(obj)) + b"".join(enc(x) for x in obj)
    if isinstance(obj, dict):
        return _head(5, len(obj)) + b"".join(enc(k) + enc(v) for k, v in obj.items())
    raise TypeError(f"cannot encode {type(obj)}")


def seq(*items) -> bytes:
    """CBOR sequence: concatenated encodings."""
    return b"".join(enc(x) for x in items)


def dec(data: bytes, pos: int = 0):
    """Decode one item; return (value, new_pos)."""
    if pos >= len(data):
        raise ValueError("truncated CBOR")
    ib = data[pos]
    major, ai = ib >> 5, ib & 0x1F
    pos += 1
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        size = 1 << (ai - 24)
        if pos + size > len(data):
            raise ValueError("truncated CBOR")
        n = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    else:
        raise ValueError("unsupported CBOR item")
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        if pos + n > len(data):
            raise ValueError("truncated CBOR")
        raw = data[pos:pos + n]
        return (bytes(raw) if major == 2 else raw.decode("utf-8")), pos + n
    if major == 4:
        out = []
        for _ in range(n):
            v, pos = dec(data, pos)
            out.append(v)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(n):
            k, pos = dec(data, pos)
            out[k], pos = dec(data, pos)
        return out, pos
    raise ValueError("unsupported CBOR major type")
