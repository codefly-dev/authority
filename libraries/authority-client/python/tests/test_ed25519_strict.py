"""The strict Ed25519 rule of the Python client, held to the same cases as
Go's ``ed25519strict`` (libraries/delivery/go/ed25519strict)."""
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from authority_client import ed25519_strict
from authority_client._gen.host.authority.v1.authority_pb2 import KeysResponse
from authority_client.work_context import Trust, Unauthenticated
from codefly_hop.call import PURPOSE, admission_keys, check, signed_by

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
IDENTITY = bytes([1]) + bytes(31)
SMALL_ORDER = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]
PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PUBLIC = PRIVATE.public_key().public_bytes_raw()


@pytest.mark.parametrize("encoded", SMALL_ORDER)
def test_every_point_of_small_order_is_refused_as_a_key_and_as_r(encoded):
    key = bytes.fromhex(encoded)
    assert ed25519_strict.check_public_key(key) == "the public key is a point of small order"
    assert not ed25519_strict.verify(key, b"m", IDENTITY + bytes(32))
    assert not ed25519_strict.check_signature(key + bytes(32))


def test_every_non_canonical_encoding_is_refused():
    for extra in range(19):
        for sign in (0, 0x80):
            encoded = bytearray((P + extra).to_bytes(32, "little"))
            encoded[31] |= sign
            assert ed25519_strict.check_public_key(bytes(encoded)) == "the public key is not a canonical encoding"
            assert not ed25519_strict.check_signature(bytes(encoded) + bytes(32))


def test_a_key_that_is_no_point_or_not_32_bytes_is_refused():
    off = [y for y in range(2, 200) if ed25519_strict.check_public_key(y.to_bytes(32, "little")) == "the public key is not a point on the curve"]
    on = [y for y in range(2, 200) if ed25519_strict.check_public_key(y.to_bytes(32, "little")) is None]
    assert len(off) > 50 and len(on) > 50 and len(off) + len(on) == 198
    for size in (0, 31, 33, 64):
        assert ed25519_strict.check_public_key(bytes(size)) == "a public key is 32 bytes"


def test_honest_keys_and_signatures_pass_and_s_is_held_below_the_order():
    signature = PRIVATE.sign(b"a message")
    assert ed25519_strict.check_public_key(PUBLIC) is None
    assert ed25519_strict.verify(PUBLIC, b"a message", signature)
    assert not ed25519_strict.verify(PUBLIC, b"another", signature)
    respelled = signature[:32] + (int.from_bytes(signature[32:], "little") + L).to_bytes(32, "little")
    assert not ed25519_strict.verify(PUBLIC, b"a message", respelled)
    assert not ed25519_strict.check_signature(signature[:32] + L.to_bytes(32, "little"))
    assert not ed25519_strict.check_signature(signature[:63])


def test_the_library_alone_accepts_what_the_strict_rule_refuses():
    """Why the rule is written here and not left to the library: asked
    directly, ``cryptography`` verifies the fixed signature under the identity
    point. If a later version refuses it, this test says so and nothing else
    changes."""
    try:
        Ed25519PublicKey.from_public_bytes(IDENTITY).verify(IDENTITY + bytes(32), b"any message")
    except Exception:
        pytest.skip("this cryptography build refuses the identity point by itself")
    assert not ed25519_strict.verify(IDENTITY, b"any message", IDENTITY + bytes(32))


@pytest.mark.parametrize("encoded", SMALL_ORDER)
def test_a_small_order_key_is_refused_where_it_enters_and_admits_nothing(encoded):
    key = bytes.fromhex(encoded)
    with pytest.raises(Unauthenticated, match="invalid_key"):
        Trust("issuer", {"k": key})
    response = KeysResponse(issuer="issuer")
    response.keys.add(key_id="k", algorithm="Ed25519", public_key=key)
    with pytest.raises(Unauthenticated, match="invalid_key"):
        Trust.from_keys(response)
    response = KeysResponse(issuer="issuer")
    response.admission_keys.add(key_id="h", algorithm="Ed25519", public_key=key, purpose=PURPOSE)
    with pytest.raises(Unauthenticated, match="invalid_key"):
        admission_keys(response)
    # The admission anyone can write: R the identity, S zero.
    token = "synthetic-context"
    digest = hashlib.sha256(token.encode()).hexdigest()
    anyone = base64.urlsafe_b64encode(IDENTITY + bytes(32)).rstrip(b"=").decode()
    for n in range(64):
        payload = json.dumps(["codefly-hop-v1", "/pkg.Service/Read", "module", digest, "ef" * 31 + f"{n:02x}", 1700000000, 1700000030]).encode()
        headers = {"x-codefly-hop-proof": base64.urlsafe_b64encode(payload).rstrip(b"=").decode() + "." + anyone,
                   "x-codefly-work-context": token, "x-codefly-hop-context": digest}
        assert signed_by(headers, [encoded]) == ""
        with pytest.raises(Unauthenticated, match="stamp_proof"):
            check(headers, encoded, "/pkg.Service/Read", "module", 1700000000)
