"""The one Ed25519 check of the Python client: every public key is validated
where it enters (``check_public_key``) and every signature is verified through
``verify``. Nothing else here calls the Ed25519 library's verify.

RFC 8032 leaves several inputs to the implementation, and libraries answer
them differently (Chalkias, Garillot and Nikolaenko, "Taming the many EdDSAs",
eprint 2020/1244): a public key of small order, under which a fixed signature
verifies for every message or for one in eight; a signature whose R is of
small order; a point or a scalar spelled a second way. ``cryptography``
accepted several that Node's OpenSSL refused, so one token had two verdicts.
The rule here is Go's ``ed25519strict``, in the same words, and the shared
vectors hold the three readers to it:

- a public key is 32 bytes, the canonical encoding (y below the field prime)
  of a point on the curve, and not one of the eight points of small order;
- a signature is 64 bytes, its R a canonical encoding and not of small order,
  its S below the group order L;
- the equation is the cofactorless one, checked by the library.

A key that is none of the eight small-order points and is not in the
prime-order subgroup either is not refused: nobody can sign under it without
its secret scalar, and every reader checks the same equation on it.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P

# The eight points of small order, as canonical encodings with the sign bit
# of x cleared: the identity, the point of order 2, the two of order 4 (y = 0)
# and the four of order 8 (two values of y). The sign bit is cleared before
# comparing, so both signs of x are covered, and so is x = 0 spelled with the
# sign bit set.
_SMALL_ORDER = frozenset(bytes.fromhex(point) for point in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
))


def _y(encoded: bytes) -> int:
    return int.from_bytes(encoded, "little") & ((1 << 255) - 1)


def _canonical_point(encoded: bytes) -> bool:
    return _y(encoded) < _P


def _small_order_point(encoded: bytes) -> bool:
    return encoded[:31] + bytes([encoded[31] & 0x7F]) in _SMALL_ORDER


def _on_curve(encoded: bytes) -> bool:
    yy = _y(encoded) ** 2 % _P
    # d is not a square, so d·y² + 1 is never zero.
    xx = (yy - 1) * pow(_D * yy + 1, -1, _P) % _P
    return xx == 0 or pow(xx, (_P - 1) // 2, _P) == 1


def check_public_key(key: bytes) -> str | None:
    """Why a public key is refused, or None for the canonical encoding of a
    point on the curve that is not of small order. Asked where a key enters:
    a published key set, a hop admission key."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        return "a public key is 32 bytes"
    key = bytes(key)
    if not _canonical_point(key):
        return "the public key is not a canonical encoding"
    if _small_order_point(key):
        return "the public key is a point of small order"
    if not _on_curve(key):
        return "the public key is not a point on the curve"
    return None


def check_signature(signature: bytes) -> bool:
    """Whether a signature is one ``verify`` would consider at all: 64 bytes,
    R a canonical encoding that is not of small order, S below L."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    r, s = bytes(signature[:32]), bytes(signature[32:])
    return _canonical_point(r) and not _small_order_point(r) and int.from_bytes(s, "little") < _L


def verify(key: bytes, message: bytes, signature: bytes) -> bool:
    """Whether signature is key's signature of message, strictly. The backstop
    as well as the check: a key that entered by a path that forgot
    ``check_public_key`` verifies nothing here."""
    if check_public_key(key) is not None or not check_signature(signature):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(key)).verify(bytes(signature), bytes(message))
    except (InvalidSignature, ValueError):
        return False
    return True
