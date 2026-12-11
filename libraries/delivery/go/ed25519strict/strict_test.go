package ed25519strict

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"testing"
)

// The curve in big integers, to write the keys and signatures no honest
// signer would. Nothing the package runs.
var groupL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

type point struct{ x, y *big.Int }

func fmod(v *big.Int) *big.Int    { return v.Mod(v, fieldP) }
func fmul(a, b *big.Int) *big.Int { return fmod(new(big.Int).Mul(a, b)) }

func (p point) add(q point) point {
	x1y2, x2y1 := fmul(p.x, q.y), fmul(q.x, p.y)
	y1y2, x1x2 := fmul(p.y, q.y), fmul(p.x, q.x)
	dxy := fmul(curveD, fmul(x1x2, y1y2))
	x := fmul(fmod(new(big.Int).Add(x1y2, x2y1)), new(big.Int).ModInverse(fmod(new(big.Int).Add(big.NewInt(1), dxy)), fieldP))
	y := fmul(fmod(new(big.Int).Add(y1y2, x1x2)), new(big.Int).ModInverse(fmod(new(big.Int).Sub(big.NewInt(1), dxy)), fieldP))
	return point{x, y}
}

func (p point) times(k *big.Int) point {
	out := point{big.NewInt(0), big.NewInt(1)}
	for bit := k.BitLen() - 1; bit >= 0; bit-- {
		out = out.add(out)
		if k.Bit(bit) == 1 {
			out = out.add(p)
		}
	}
	return out
}

func little(v *big.Int) []byte {
	out := v.FillBytes(make([]byte, 32))
	slices.Reverse(out)
	return out
}

func fromLittle(raw []byte) *big.Int {
	reversed := slices.Clone(raw)
	slices.Reverse(reversed)
	return new(big.Int).SetBytes(reversed)
}

func (p point) encode() []byte {
	out := little(p.y)
	out[31] |= byte(p.x.Bit(0)) << 7
	return out
}

// decode is the point raw spells, reading y mod p; ok is false when y has no x.
func decode(raw []byte) (point, bool) {
	sign := raw[31] >> 7
	clear := slices.Clone(raw)
	clear[31] &= 0x7f
	y := fmod(fromLittle(clear))
	yy := fmul(y, y)
	xx := fmul(fmod(new(big.Int).Sub(yy, big.NewInt(1))), new(big.Int).ModInverse(fmod(new(big.Int).Add(fmul(curveD, yy), big.NewInt(1))), fieldP))
	x := new(big.Int).ModSqrt(xx, fieldP)
	if x == nil {
		return point{}, false
	}
	if byte(x.Bit(0)) != sign {
		x = fmod(new(big.Int).Neg(x))
	}
	return point{x, y}, true
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func challenge(r, a, message []byte) *big.Int {
	sum := sha512.Sum512(slices.Concat(r, a, message))
	wide := slices.Clone(sum[:])
	slices.Reverse(wide)
	k := new(big.Int).SetBytes(wide)
	return k.Mod(k, groupL)
}

var (
	base, _    = decode(mustHex("5866666666666666666666666666666666666666666666666666666666666666"))
	orderEight = mustHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	identity   = mustHex("0100000000000000000000000000000000000000000000000000000000000000")
)

func mustHex(s string) []byte {
	raw, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return raw
}

// secretOf is the scalar of a private key, as RFC 8032 derives it.
func secretOf(private ed25519.PrivateKey) *big.Int {
	seed := sha512.Sum512(private.Seed())
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64
	return fromLittle(seed[:32])
}

func testKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	public := private.Public().(ed25519.PublicKey)
	if !bytes.Equal(base.times(secretOf(private)).encode(), public) {
		t.Fatal("the test's curve arithmetic does not reproduce a public key")
	}
	return public, private
}

// The table the package compares against is the curve's: the eight multiples
// of a point of order 8 are eight distinct points, each refused, in either
// spelling of a zero x, and the table holds nothing else.
func TestEveryPointOfSmallOrderIsRefusedAsAKey(t *testing.T) {
	eight, ok := decode(orderEight)
	if !ok {
		t.Fatal("the order-8 point does not decode")
	}
	seen := map[string]bool{}
	for n := int64(0); n < 8; n++ {
		encoded := eight.times(big.NewInt(n)).encode()
		seen[hex.EncodeToString(encoded)] = true
		if err := CheckPublicKey(encoded); !errors.Is(err, ErrSmallOrder) {
			t.Errorf("%d·T (%x) is a point of small order and was answered %v", n, encoded, err)
		}
		if Verify(encoded, nil, make([]byte, 64)) {
			t.Errorf("%d·T verifies", n)
		}
		// x = 0 with the sign bit set: a second spelling a lenient decoder reads.
		flipped := slices.Clone(encoded)
		flipped[31] ^= 0x80
		if err := CheckPublicKey(flipped); !errors.Is(err, ErrSmallOrder) {
			t.Errorf("%x was answered %v", flipped, err)
		}
	}
	if len(seen) != 8 {
		t.Fatalf("the multiples of the order-8 point are %d points, want 8", len(seen))
	}
	for _, entry := range smallOrder {
		p, ok := decode(entry[:])
		if !ok || !bytes.Equal(p.times(big.NewInt(8)).encode(), identity) {
			t.Errorf("the table holds %x, which is not a point of small order", entry)
		}
	}
}

// Every encoding whose y is not below the prime is refused: the nineteen
// values p .. 2^255-1, under either sign bit. Two of them spell points of
// small order (y = p is y = 0, y = p + 1 is the identity); they are refused
// as non-canonical first.
func TestEveryNonCanonicalEncodingIsRefused(t *testing.T) {
	for extra := int64(0); extra < 19; extra++ {
		for _, sign := range []byte{0, 0x80} {
			encoded := little(new(big.Int).Add(fieldP, big.NewInt(extra)))
			encoded[31] |= sign
			if err := CheckPublicKey(encoded); !errors.Is(err, ErrNotCanonical) {
				t.Errorf("y = p + %d (%x) was answered %v", extra, encoded, err)
			}
			if Verify(encoded, nil, make([]byte, 64)) {
				t.Errorf("y = p + %d verifies as a key", extra)
			}
			if CheckSignature(slices.Concat(encoded, make([]byte, 32))) {
				t.Errorf("y = p + %d is admitted as R", extra)
			}
		}
	}
	// The largest canonical y, p - 1, is the point of order 2: the boundary
	// is exact on both sides.
	if err := CheckPublicKey(little(new(big.Int).Sub(fieldP, big.NewInt(1)))); !errors.Is(err, ErrSmallOrder) {
		t.Errorf("y = p - 1 was answered %v", err)
	}
}

func TestAKeyThatIsNotAPointOrNot32BytesIsRefused(t *testing.T) {
	offCurve := 0
	for y := int64(2); y < 200; y++ {
		encoded := little(big.NewInt(y))
		_, isPoint := decode(encoded)
		err := CheckPublicKey(encoded)
		if isPoint != (err == nil) {
			t.Errorf("y = %d: a point is %v, the check answered %v", y, isPoint, err)
		}
		if !isPoint {
			offCurve++
			if !errors.Is(err, ErrNotOnCurve) {
				t.Errorf("y = %d is on no curve and was answered %v", y, err)
			}
			if Verify(encoded, nil, make([]byte, 64)) {
				t.Errorf("y = %d verifies", y)
			}
		}
	}
	if offCurve < 50 {
		t.Fatalf("only %d of 198 small y have no x; the reference is wrong", offCurve)
	}
	for _, size := range []int{0, 1, 31, 33, 64} {
		if err := CheckPublicKey(make([]byte, size)); !errors.Is(err, ErrKeySize) && size != 32 {
			t.Errorf("a %d-byte key was answered %v", size, err)
		}
		if Verify(make([]byte, size), nil, make([]byte, 64)) {
			t.Errorf("a %d-byte key verifies", size)
		}
	}
}

// An honest key and its signatures pass; the strict check and the standard
// library agree on them.
func TestHonestKeysAndSignaturesPass(t *testing.T) {
	for n := 0; n < 200; n++ {
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(n)}, 32))
		public := private.Public().(ed25519.PublicKey)
		if err := CheckPublicKey(public); err != nil {
			t.Fatalf("an honest key is refused: %v", err)
		}
		message := []byte{byte(n), 1, 2}
		signature := ed25519.Sign(private, message)
		if !CheckSignature(signature) || !Verify(public, message, signature) {
			t.Fatal("an honest signature is refused")
		}
		if Verify(public, append(message, 0), signature) {
			t.Fatal("a signature verifies over another message")
		}
	}
}

// The edge cases of eprint 2020/1244, each built here, each first shown to be
// what it claims (the standard library ACCEPTS the ones marked lenient), and
// each refused.
func TestTheEdgeCasesOfTamingTheManyEdDSAsAreRefused(t *testing.T) {
	public, private := testKey(t)
	secret := secretOf(private)
	message := []byte("a message")
	zero := make([]byte, 32)
	eight, _ := decode(orderEight)
	scalar := func(k, a *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(k, a), groupL) }

	type edge struct {
		name               string
		key, message, sig  []byte
		lenientLibraryPass bool
	}
	var cases []edge
	// Small-order key, R the identity, S zero: anyone writes it.
	cases = append(cases, edge{"the key is the identity", identity, message, slices.Concat(identity, zero), true})
	for n := 0; ; n++ {
		drawn := append([]byte("draw "), byte(n))
		if new(big.Int).Mod(challenge(identity, orderEight, drawn), big.NewInt(8)).Sign() == 0 {
			cases = append(cases, edge{"the key has order 8", orderEight, drawn, slices.Concat(identity, zero), true})
			break
		}
	}
	// The authority's own key, R the identity: S = k·a.
	cases = append(cases, edge{"R is the identity", public, message, slices.Concat(identity, little(scalar(challenge(identity, public, message), secret))), true})
	// A mixed-order key A = a·B + T, and R of small order chosen so that
	// R = -k·T: S = k·a satisfies S·B = R + k·A. The key passes the key
	// check; only the rule on R refuses the signature.
	mixedKey := base.times(secret).add(eight).encode()
	if err := CheckPublicKey(mixedKey); err != nil {
		t.Fatalf("the mixed-order key is refused as a key (%v); the case below would prove nothing about R", err)
	}
	found := false
	for n := 0; n < 4096 && !found; n++ {
		drawn := append([]byte("mixed "), byte(n), byte(n>>8))
		for m := int64(1); m < 8 && !found; m++ {
			r := eight.times(big.NewInt(m)).encode()
			k := challenge(r, mixedKey, drawn)
			// R + k·T is the identity.
			if bytes.Equal(eight.times(big.NewInt(m)).add(eight.times(k)).encode(), identity) {
				cases = append(cases, edge{"R of small order under a mixed-order key", mixedKey, drawn, slices.Concat(r, little(scalar(k, secret))), true})
				found = true
			}
		}
	}
	if !found {
		t.Fatal("no message makes a small-order R verify under the mixed-order key")
	}
	// S + L: the same scalar, spelled a second way; and S = L, zero spelled so.
	genuine := ed25519.Sign(private, message)
	cases = append(cases, edge{"S is not reduced", public, message, slices.Concat(genuine[:32], little(new(big.Int).Add(fromLittle(genuine[32:]), groupL))), false})
	cases = append(cases, edge{"S is L under a small-order key", identity, message, slices.Concat(identity, little(groupL)), false})
	// R spelled y = p + 1.
	spelled := mustHex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	cases = append(cases, edge{"R is not canonical", public, message, slices.Concat(spelled, little(scalar(challenge(spelled, public, message), secret))), false})
	// Cofactored only: R = r·B + T, S = r + k·a.
	nonce := big.NewInt(0x5eed)
	mixedR := base.times(nonce).add(eight).encode()
	mixedS := scalar(challenge(mixedR, public, message), secret)
	mixedS.Add(mixedS, nonce).Mod(mixedS, groupL)
	cases = append(cases, edge{"valid only under cofactored verification", public, message, slices.Concat(mixedR, little(mixedS)), false})

	for _, c := range cases {
		if got := ed25519.Verify(c.key, c.message, c.sig); got != c.lenientLibraryPass {
			t.Errorf("%s: crypto/ed25519 answers %v, the case was built to be answered %v", c.name, got, c.lenientLibraryPass)
		}
		if Verify(c.key, c.message, c.sig) {
			t.Errorf("%s: verifies", c.name)
		}
	}

	// The one verdict on a mixed-order key: a signature its holder wrote, which
	// satisfies the cofactorless equation, verifies (see the package comment).
	for n := 0; ; n++ {
		drawn := append([]byte("held "), byte(n), byte(n>>8))
		r := base.times(nonce).encode()
		k := challenge(r, mixedKey, drawn)
		if new(big.Int).Mod(k, big.NewInt(8)).Sign() != 0 {
			continue // k·T must vanish for S·B = R + k·A
		}
		s := new(big.Int).Add(nonce, scalar(k, secret))
		if !Verify(mixedKey, drawn, slices.Concat(r, little(s.Mod(s, groupL)))) {
			t.Error("a signature by the holder of a mixed-order key, valid cofactorless, is refused")
		}
		break
	}
}

// FuzzVerify: whatever the bytes, what verifies strictly verifies under the
// standard library, under a key that passes the key check, with a signature
// that passes the signature check; and nothing panics.
func FuzzVerify(f *testing.F) {
	public, private := testKey(f)
	message := []byte("a message")
	genuine := ed25519.Sign(private, message)
	f.Add([]byte(public), message, genuine)
	f.Add(identity, message, slices.Concat(identity, make([]byte, 32)))
	f.Add(orderEight, []byte("draw \x05"), slices.Concat(identity, make([]byte, 32)))
	f.Add(mustHex("0100000000000000000000000000000000000000000000000000000000000080"), message, slices.Concat(identity, make([]byte, 32)))
	f.Add(mustHex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), message, slices.Concat(identity, make([]byte, 32)))
	f.Add([]byte(public), message, slices.Concat(genuine[:32], little(new(big.Int).Add(fromLittle(genuine[32:]), groupL))))
	f.Add([]byte(public), message, slices.Concat(identity, genuine[32:]))
	f.Fuzz(func(t *testing.T, key, message, signature []byte) {
		keyErr := CheckPublicKey(key)
		if !Verify(key, message, signature) {
			return
		}
		if keyErr != nil {
			t.Fatalf("a signature verifies under a key the key check refuses: %v", keyErr)
		}
		if !CheckSignature(signature) || !ed25519.Verify(key, message, signature) {
			t.Fatal("a signature verifies strictly and not under the standard library")
		}
		if smallOrderPoint(signature[:32]) || smallOrderPoint(key) {
			t.Fatal("a point of small order verifies")
		}
	})
}
