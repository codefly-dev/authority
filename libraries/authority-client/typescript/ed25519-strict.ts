/** The one Ed25519 check of the TypeScript client: every public key is
 * validated where it enters (checkPublicKey) and every signature is verified
 * through strictVerify. Nothing else here calls node:crypto's verify.
 *
 * RFC 8032 leaves several inputs to the implementation, and libraries answer
 * them differently (Chalkias, Garillot and Nikolaenko, "Taming the many
 * EdDSAs", eprint 2020/1244): a public key of small order, under which a fixed
 * signature verifies for every message or for one in eight; a signature whose
 * R is of small order; a point or a scalar spelled a second way. Node's
 * OpenSSL 3.5 happens to refuse those at verify, where Go's crypto/ed25519
 * and Python's cryptography accepted several; that answer is the library's
 * and moves with its version, so the rule is written here, as Go's
 * ed25519strict and Python's ed25519_strict state it, and the shared vectors
 * hold the three readers to it:
 *
 *  - a public key is 32 bytes, the canonical encoding (y below the field
 *    prime) of a point on the curve, and not one of the eight points of small
 *    order;
 *  - a signature is 64 bytes, its R a canonical encoding and not of small
 *    order, its S below the group order L;
 *  - the equation is the cofactorless one, checked by the library.
 *
 * A key that is none of the eight small-order points and is not in the
 * prime-order subgroup either is not refused: nobody can sign under it
 * without its secret scalar, and every reader checks the same equation. */
import { createPublicKey, verify } from "node:crypto";

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n, b = ((base % P) + P) % P;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = result * b % P;
    b = b * b % P;
  }
  return result;
}

/** -121665/121666, the d of -x² + y² = 1 + d·x²·y². */
const D = (P - 121665n) * power(121666n, P - 2n) % P;

/** The eight points of small order, as canonical encodings with the sign bit
 * of x cleared: the identity, the point of order 2, the two of order 4
 * (y = 0) and the four of order 8 (two values of y). The sign bit is cleared
 * before comparing, so both signs of x are covered, and so is x = 0 spelled
 * with the sign bit set. */
const SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
]);

function little(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]);
  return value;
}

const y = (encoded: Uint8Array): bigint => little(encoded) & ((1n << 255n) - 1n);
const canonicalPoint = (encoded: Uint8Array): boolean => y(encoded) < P;

function smallOrderPoint(encoded: Uint8Array): boolean {
  const masked = Buffer.from(encoded);
  masked[31] &= 0x7f;
  return SMALL_ORDER.has(masked.toString("hex"));
}

function onCurve(encoded: Uint8Array): boolean {
  const yy = y(encoded) ** 2n % P;
  // d is not a square, so d·y² + 1 is never zero.
  const xx = (yy + P - 1n) * power(D * yy + 1n, P - 2n) % P;
  return xx === 0n || power(xx, (P - 1n) / 2n) === 1n;
}

/** Why a public key is refused, or undefined for the canonical encoding of a
 * point on the curve that is not of small order. Asked where a key enters: a
 * published key set, a hop admission key. */
export function checkPublicKey(key: Uint8Array): string | undefined {
  if (!(key instanceof Uint8Array) || key.length !== 32) return "a public key is 32 bytes";
  if (!canonicalPoint(key)) return "the public key is not a canonical encoding";
  if (smallOrderPoint(key)) return "the public key is a point of small order";
  if (!onCurve(key)) return "the public key is not a point on the curve";
  return undefined;
}

/** Whether a signature is one strictVerify would consider at all: 64 bytes,
 * R a canonical encoding that is not of small order, S below L. */
export function checkSignature(signature: Uint8Array): boolean {
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
  const r = signature.subarray(0, 32);
  return canonicalPoint(r) && !smallOrderPoint(r) && little(signature.subarray(32)) < L;
}

/** Whether signature is key's signature of message, strictly. The backstop as
 * well as the check: a key that entered by a path that forgot checkPublicKey
 * verifies nothing here. */
export function strictVerify(key: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (checkPublicKey(key) !== undefined || !checkSignature(signature)) return false;
  try {
    const published = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(key).toString("base64url") }, format: "jwk" });
    return verify(null, message, published, signature);
  } catch {
    return false;
  }
}
