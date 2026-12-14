// Package ed25519strict is the one Ed25519 check of this repository's Go code:
// every public key is validated where it enters (CheckPublicKey), and every
// signature is verified through Verify. Nothing else here calls
// crypto/ed25519's Verify.
//
// RFC 8032 leaves several inputs to the implementation, and libraries answer
// them differently (Chalkias, Garillot and Nikolaenko, "Taming the many
// EdDSAs", eprint 2020/1244): a public key of small order, under which a
// fixed signature verifies for every message or for one in eight; a
// signature whose R is of small order; a point or a scalar spelled a second
// way. One token then has two verdicts, depending on the language of the
// module that reads it. The rule here is the strict one, and the Python and
// TypeScript clients hold the same rule in the same words
// (authority_client/ed25519_strict.py, ed25519-strict.ts):
//
//   - a public key is 32 bytes, the canonical encoding (y below the field
//     prime) of a point on the curve, and not one of the eight points of
//     small order;
//   - a signature is 64 bytes, its R a canonical encoding and not of small
//     order, its S below the group order L;
//   - the equation is the cofactorless one, [S]B = R + [k]A, checked by
//     recomputing R and comparing its encoding (crypto/ed25519).
//
// A key that is none of the eight small-order points and is not in the
// prime-order subgroup either (a "mixed-order" key) is not refused: nobody
// can write a signature under it without its secret scalar, and every
// verifier here checks the same cofactorless equation on it, so it has one
// verdict. Refusing it would cost a scalar multiplication per key.
//
// The package imports the standard library alone, so every module of the
// repository can require it.
package ed25519strict

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

// The refusals of CheckPublicKey, fixed text that names no key.
var (
	ErrKeySize      = errors.New("ed25519: a public key is 32 bytes")
	ErrNotCanonical = errors.New("ed25519: the public key is not a canonical encoding: its y is not below the field prime")
	ErrSmallOrder   = errors.New("ed25519: the public key is a point of small order, under which a signature anyone can write verifies")
	ErrNotOnCurve   = errors.New("ed25519: the public key is not a point on the curve")
)

// smallOrder is the eight points of small order, as their canonical
// encodings with the sign bit of x cleared: the identity (y = 1), the point
// of order 2 (y = -1), the two of order 4 (y = 0) and the four of order 8
// (two values of y). The sign bit is cleared before comparing, so both signs
// of x are covered, and so is the second spelling a lenient decoder reads
// for the identity and the point of order 2 (x = 0 with the sign bit set).
var smallOrder = [5][32]byte{
	{0x01},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
}

// groupOrder is L, the order of the base point, little-endian as S is sent.
var groupOrder = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

var (
	one    = big.NewInt(1)
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	// curveD is -121665/121666, the d of -x² + y² = 1 + d·x²·y².
	curveD = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		d.Mul(d, big.NewInt(-121665))
		return d.Mod(d, fieldP)
	}()
)

// canonicalPoint is whether the 32 bytes spell a y below the field prime
// 2^255 - 19. The top bit is the sign of x and no part of y.
func canonicalPoint(encoded []byte) bool {
	if encoded[31]&0x7f != 0x7f {
		return true
	}
	for i := 30; i >= 1; i-- {
		if encoded[i] != 0xff {
			return true
		}
	}
	return encoded[0] < 0xed
}

// smallOrderPoint is whether the 32 bytes spell one of the eight points of
// small order.
func smallOrderPoint(encoded []byte) bool {
	var masked [32]byte
	copy(masked[:], encoded)
	masked[31] &= 0x7f
	for _, point := range smallOrder {
		if masked == point {
			return true
		}
	}
	return false
}

// onCurve is whether a canonical y has an x: x² = (y² - 1)/(d·y² + 1) is a
// square of the field.
func onCurve(encoded []byte) bool {
	var be [32]byte
	for i, b := range encoded {
		be[31-i] = b
	}
	be[0] &= 0x7f
	y := new(big.Int).SetBytes(be[:])
	yy := new(big.Int).Mul(y, y)
	yy.Mod(yy, fieldP)
	u := new(big.Int).Sub(yy, one)
	u.Mod(u, fieldP)
	v := new(big.Int).Mul(curveD, yy)
	v.Add(v, one).Mod(v, fieldP)
	// d is not a square, so d·y² + 1 is never zero and v has an inverse.
	xx := u.Mul(u, v.ModInverse(v, fieldP))
	xx.Mod(xx, fieldP)
	return xx.Sign() == 0 || big.Jacobi(xx, fieldP) == 1
}

// CheckPublicKey is the check a public key passes where it enters: a
// published key set, an admission key being registered, a pinned release or
// launcher key, the key a workload credential is bound to. It answers nil for
// the canonical encoding of a point on the curve that is not of small order,
// and otherwise which rule the key breaks.
func CheckPublicKey(key []byte) error {
	switch {
	case len(key) != ed25519.PublicKeySize:
		return ErrKeySize
	case !canonicalPoint(key):
		return ErrNotCanonical
	case smallOrderPoint(key):
		return ErrSmallOrder
	case !onCurve(key):
		return ErrNotOnCurve
	}
	return nil
}

// CheckSignature is whether signature is one Verify would consider at all,
// whatever the key and the message: 64 bytes, R a canonical encoding that is
// not a point of small order, S below L. A reader that verifies through a
// library it cannot change (the pinned Work Context codec) asks this beside
// that library's own verdict.
func CheckSignature(signature []byte) bool {
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	r, s := signature[:32], signature[32:]
	if !canonicalPoint(r) || smallOrderPoint(r) {
		return false
	}
	for i := 31; i >= 0; i-- {
		if s[i] != groupOrder[i] {
			return s[i] < groupOrder[i]
		}
	}
	return false // S is L itself
}

// Verify is whether signature is key's signature of message, strictly: the
// key passes CheckPublicKey, the signature CheckSignature, and the
// cofactorless equation holds. It is the backstop as well as the check: a
// key that entered by a path that forgot CheckPublicKey verifies nothing
// here.
func Verify(key ed25519.PublicKey, message, signature []byte) bool {
	// The curve test is left to the standard library's decoding of the key
	// below, which refuses a y with no x: nothing is skipped, and the
	// per-call cost is three comparisons of 32 bytes.
	if len(key) != ed25519.PublicKeySize || !canonicalPoint(key) || smallOrderPoint(key) {
		return false
	}
	return CheckSignature(signature) && ed25519.Verify(key, message, signature)
}
