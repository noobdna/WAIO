"""Signature *verification* primitives in pure Python (no third-party deps).

Used only for verifying public signatures (DKIM). No private keys, no
signing, no secrets. Verification uses public data only, so timing side
channels do not matter here.

- RSA PKCS#1 v1.5 with SHA-256 / SHA-1: the whole expected encoding is
  compared (no ASN.1 parsing of the decrypted block -> no Bleichenbacher
  '06 parsing forgeries).
- Ed25519 (RFC 8032 section 5.1.7), with canonical-S and point checks.
"""

import base64
import hashlib

# ----------------------------------------------------------------- DER


class DERError(ValueError):
    pass


def _der_read(buf, pos):
    if pos + 2 > len(buf):
        raise DERError("truncated")
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise DERError("bad length")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise DERError("truncated value")
    return tag, buf[pos:pos + ln], pos + ln


def _der_seq(buf):
    out, pos = [], 0
    while pos < len(buf):
        tag, val, pos = _der_read(buf, pos)
        out.append((tag, val))
    return out


_RSA_OID = bytes.fromhex("2a864886f70d010101")


def parse_rsa_public_key(der):
    """Accept SubjectPublicKeyInfo or bare PKCS#1 RSAPublicKey. -> (n, e)."""
    tag, body, end = _der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise DERError("not a SEQUENCE")
    items = _der_seq(body)
    if len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x03:
        alg = _der_seq(items[0][1])
        if not alg or alg[0][0] != 0x06 or alg[0][1] != _RSA_OID:
            raise DERError("not rsaEncryption")
        bits = items[1][1]
        if not bits or bits[0] != 0:
            raise DERError("bad BIT STRING")
        return parse_rsa_public_key(bits[1:])
    if len(items) == 2 and items[0][0] == 0x02 and items[1][0] == 0x02:
        n = int.from_bytes(items[0][1], "big")
        e = int.from_bytes(items[1][1], "big")
        if n <= 0 or e < 3 or e % 2 == 0:
            raise DERError("bad RSA parameters")
        return n, e
    raise DERError("unrecognized RSA key structure")


_DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}


def rsa_pkcs1v15_verify(n, e, signature, message, hash_name="sha256"):
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    digest = hashlib.new(hash_name, message).digest()
    t = _DIGEST_INFO[hash_name] + digest
    if k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return em == expected


# ------------------------------------------------------------- Ed25519

_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _inv(x):
    return pow(x, _p - 2, _p)


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _I % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_By = 4 * _inv(5) % _p
_Bx = _recover_x(_By, 0)
_B = (_Bx, _By, 1, _Bx * _By % _p)
_ZERO = (0, 1, 1, 0)


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = _ZERO
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and \
        (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _decompress(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _p)


def ed25519_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    A = _decompress(public)
    if A is None:
        return False
    Rs = signature[:32]
    R = _decompress(Rs)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False  # non-canonical S (malleability)
    h = int.from_bytes(hashlib.sha512(Rs + public + message).digest(), "little") % _L
    return _equal(_mul(s, _B), _add(R, _mul(h, A)))


def b64(s):
    s = "".join(s.split())
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
