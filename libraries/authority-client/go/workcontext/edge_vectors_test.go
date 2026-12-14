package workcontext_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The negative vectors on which verifiers are known to DISAGREE with each
// other, added to the shared file so the Go, Python and TypeScript readers
// are each held to them:
//
//   - the Ed25519 edge cases of Chalkias, Garillot and Nikolaenko, "Taming the
//     many EdDSAs" (eprint 2020/1244): small-order public keys and R,
//     non-canonical S, non-canonical point encodings, and a signature only
//     cofactored verification accepts. RFC 8032 leaves several of them to the
//     implementation, so two libraries can each be "correct" and answer
//     differently on the same token;
//   - encodings of an otherwise valid, validly signed payload that protobuf
//     parsers accept and that are not the canonical one.
//
// Every negative one is refused by every reader, for the reason the vector
// names: the three readers apply one rule (ed25519strict in Go,
// ed25519_strict.py, ed25519-strict.ts) before or beside their Ed25519
// library, so the verdict no longer depends on the library or its version.
// Each vector the libraries used to disagree on is first shown here to be
// what it claims: crypto/ed25519 itself still ACCEPTS it (lenientLibrary).

// The curve, in big integers: enough arithmetic to write a signature no
// honest signer would, and nothing a verifier here runs.
var (
	fieldP    = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	groupL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	curveD    = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		return d.Mul(d, big.NewInt(-121665)).Mod(d, fieldP)
	}()
)

type point struct{ x, y *big.Int }

func mod(v *big.Int) *big.Int { return v.Mod(v, fieldP) }

func mul(a, b *big.Int) *big.Int { return mod(new(big.Int).Mul(a, b)) }

func (p point) add(q point) point {
	x1y2, x2y1 := mul(p.x, q.y), mul(q.x, p.y)
	y1y2, x1x2 := mul(p.y, q.y), mul(p.x, q.x)
	dxy := mul(curveD, mul(x1x2, y1y2))
	x := mul(mod(new(big.Int).Add(x1y2, x2y1)), new(big.Int).ModInverse(mod(new(big.Int).Add(big.NewInt(1), dxy)), fieldP))
	y := mul(mod(new(big.Int).Add(y1y2, x1x2)), new(big.Int).ModInverse(mod(new(big.Int).Sub(big.NewInt(1), dxy)), fieldP))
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

func decodePoint(t testing.TB, raw []byte) point {
	t.Helper()
	sign := raw[31] >> 7
	clear := slices.Clone(raw)
	clear[31] &= 0x7f
	y := fromLittle(clear)
	yy := mul(y, y)
	xx := mul(mod(new(big.Int).Sub(yy, big.NewInt(1))), new(big.Int).ModInverse(mod(new(big.Int).Add(mul(curveD, yy), big.NewInt(1))), fieldP))
	x := new(big.Int).ModSqrt(xx, fieldP)
	if x == nil {
		t.Fatalf("%x is not a point", raw)
	}
	if byte(x.Bit(0)) != sign {
		x = mod(new(big.Int).Neg(x))
	}
	return point{x, y}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		t.Fatalf("bad point %q", s)
	}
	return raw
}

// challenge is the scalar an Ed25519 verifier multiplies the key by:
// SHA-512(R || A || M) as a little-endian integer, mod L.
func challenge(r, a, message []byte) *big.Int {
	sum := sha512.Sum512(slices.Concat(r, a, message))
	wide := slices.Clone(sum[:])
	slices.Reverse(wide)
	k := new(big.Int).SetBytes(wide)
	return k.Mod(k, groupL)
}

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func edgeVectors(t *testing.T) []vector {
	t.Helper()
	const (
		identity        = "0100000000000000000000000000000000000000000000000000000000000000"
		orderEight      = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
		identityPlusP   = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" // y = p + 1
		identityNegZero = "0100000000000000000000000000000000000000000000000000000000000080" // x = 0, sign bit set
	)
	base := decodePoint(t, unhex(t, "5866666666666666666666666666666666666666666666666666666666666666"))
	// The test authority's secret scalar, and a check that this arithmetic
	// is the curve's: it reproduces the public key.
	seed := sha512.Sum512(signer.Seed())
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64
	secret := fromLittle(seed[:32])
	public := []byte(signer.Public().(ed25519.PublicKey))
	if !bytes.Equal(base.times(secret).encode(), public) {
		t.Fatal("the curve arithmetic does not reproduce the test authority's public key")
	}
	if eight := decodePoint(t, unhex(t, orderEight)); !bytes.Equal(eight.times(big.NewInt(8)).encode(), unhex(t, identity)) || bytes.Equal(eight.times(big.NewInt(4)).encode(), unhex(t, identity)) {
		t.Fatal("the order-8 point is not of order 8")
	}

	session := body(t, "session")
	payloadOf := func(c *basev1.WorkContextV1) []byte {
		raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var out []vector
	add := func(name, reason string, key, payload, signature []byte) {
		out = append(out, vector{Name: name, Token: b64(payload) + "." + b64(signature), Audience: session.GetAudience(), Issuer: session.GetIssuer(),
			Now: session.GetNotBeforeUnix() + 1, Keys: map[string]string{session.GetKeyId(): base64.StdEncoding.EncodeToString(key)},
			Accept: reason == "", Reason: reason})
	}
	// lenientLibrary shows a vector is what it claims: the standard library,
	// asked directly, accepts it. A vector it refuses by itself would prove
	// nothing about the strict rule.
	lenientLibrary := func(name string, key, payload, signature []byte) {
		t.Helper()
		if !ed25519.Verify(key, payload, signature) {
			t.Fatalf("%s: crypto/ed25519 refuses it by itself, so the vector does not exercise the strict rule", name)
		}
	}
	payload := payloadOf(session)
	zero := make([]byte, 32)
	// THE DISAGREEMENT THAT WAS. On the vectors shown lenient, crypto/ed25519
	// (Go 1.27) and Python's cryptography 51 accept, and Node's OpenSSL 3.5
	// refuses: one token, three verifiers, two answers. Each reader now
	// checks the key where it enters (invalid_key) and R and S beside the
	// library (signature), and all three refuse.
	const (
		orderTwo       = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
		orderFour      = "0000000000000000000000000000000000000000000000000000000000000000"
		orderFourPlusP = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" // y = p, which is y = 0
		orderEightTwo  = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
	)

	// A published key of small order signs nothing: with R the identity and
	// S zero, S·B = R + k·A holds for every message whenever k·A is the
	// identity, so ANYONE can write this "signature".
	lenientLibrary("the identity as key", unhex(t, identity), payload, slices.Concat(unhex(t, identity), zero))
	add("Ed25519: the key is the identity point", "invalid_key", unhex(t, identity), payload, slices.Concat(unhex(t, identity), zero))
	// A key of order 8 passes one message in eight; the task id is drawn
	// until this one's challenge is a multiple of 8.
	for n := 0; ; n++ {
		c := proto.CloneOf(session)
		c.TaskId = fmt.Sprintf("small-order-%d", n)
		drawn := payloadOf(c)
		if k := challenge(unhex(t, identity), unhex(t, orderEight), drawn); new(big.Int).Mod(k, big.NewInt(8)).Sign() == 0 {
			lenientLibrary("a key of order 8", unhex(t, orderEight), drawn, slices.Concat(unhex(t, identity), zero))
			add("Ed25519: the key has order 8", "invalid_key", unhex(t, orderEight), drawn, slices.Concat(unhex(t, identity), zero))
			break
		}
	}
	// The identity spelled two other ways: y = p + 1, and x = 0 with the
	// sign bit set. Neither is the canonical encoding of any point.
	for _, spelled := range []struct{ name, key string }{
		{"Ed25519: the key is the identity, y not reduced", identityPlusP},
		{"Ed25519: the key is the identity, x = 0 with the sign bit", identityNegZero},
	} {
		lenientLibrary(spelled.name, unhex(t, spelled.key), payload, slices.Concat(unhex(t, identity), zero))
		add(spelled.name, "invalid_key", unhex(t, spelled.key), payload, slices.Concat(unhex(t, identity), zero))
	}
	// The other points of small order: one message in two, four or eight
	// verifies under each with R the identity and S zero, so the task id is
	// drawn until this one's does.
	for _, small := range []struct{ name, key string }{
		{"Ed25519: the key has order 2", orderTwo},
		{"Ed25519: the key has order 4", orderFour},
		{"Ed25519: the key has order 4, y not reduced", orderFourPlusP},
		{"Ed25519: the key is the other y of order 8", orderEightTwo},
	} {
		for n := 0; ; n++ {
			c := proto.CloneOf(session)
			c.TaskId = fmt.Sprintf("small-order-%d", n)
			drawn := payloadOf(c)
			if ed25519.Verify(unhex(t, small.key), drawn, slices.Concat(unhex(t, identity), zero)) {
				add(small.name, "invalid_key", unhex(t, small.key), drawn, slices.Concat(unhex(t, identity), zero))
				break
			}
			if n > 4096 {
				t.Fatalf("%s: no drawn message verifies under it with the standard library", small.name)
			}
		}
	}
	// A key that is no point at all (the smallest y above 1 with no x), and a
	// point that is not of small order spelled with y not reduced (the
	// smallest such y, plus p). Under each, the authority's genuine
	// signature: the key is what is refused.
	genuineSession := ed25519.Sign(signer, payload)
	offCurve, respelled := false, false
	for y := int64(2); y < 19 && !(offCurve && respelled); y++ {
		xx := mul(mod(new(big.Int).Sub(mul(big.NewInt(y), big.NewInt(y)), big.NewInt(1))),
			new(big.Int).ModInverse(mod(new(big.Int).Add(mul(curveD, mul(big.NewInt(y), big.NewInt(y))), big.NewInt(1))), fieldP))
		isPoint := new(big.Int).ModSqrt(xx, fieldP) != nil
		if !isPoint && !offCurve {
			add("Ed25519: the key is not a point on the curve", "invalid_key", little(big.NewInt(y)), payload, genuineSession)
			offCurve = true
		}
		if isPoint && !respelled {
			add("Ed25519: the key is a point of large order, y not reduced", "invalid_key", little(new(big.Int).Add(fieldP, big.NewInt(y))), payload, genuineSession)
			respelled = true
		}
	}
	if !offCurve || !respelled {
		t.Fatal("no small y is off the curve, or none is on it")
	}

	// Under the authority's own key. R of small order (the identity): S = k·a
	// satisfies the equation, and only the key's holder can write it.
	smallR := little(new(big.Int).Mod(new(big.Int).Mul(challenge(unhex(t, identity), public, payload), secret), groupL))
	lenientLibrary("R the identity", public, payload, slices.Concat(unhex(t, identity), smallR))
	add("Ed25519: R is the identity point", "signature", public, payload, slices.Concat(unhex(t, identity), smallR))
	// The same R spelled y = p + 1: the challenge is over the bytes sent.
	spelledR := little(new(big.Int).Mod(new(big.Int).Mul(challenge(unhex(t, identityPlusP), public, payload), secret), groupL))
	add("Ed25519: R is not a canonical encoding", "signature", public, payload, slices.Concat(unhex(t, identityPlusP), spelledR))

	// A genuine signature with L added to S: the same scalar mod L, and a
	// second spelling of the signature unless S is required below L.
	genuine := ed25519.Sign(signer, payload)
	if !ed25519.Verify(public, payload, genuine) {
		t.Fatal("the genuine signature does not verify")
	}
	add("Ed25519: S is not reduced", "signature", public, payload, slices.Concat(genuine[:32], little(new(big.Int).Add(fromLittle(genuine[32:]), groupL))))

	// R = r·B + T for T of order 8, S = r + k·a. Then 8·S·B = 8·R + 8·k·A
	// (the cofactored equation, ZIP 215) and S·B is NOT R + k·A (the
	// cofactorless one RFC 8032 permits): a verifier of each kind answers
	// differently on the same bytes.
	nonce := new(big.Int).SetInt64(0x5eed)
	mixedR := base.times(nonce).add(decodePoint(t, unhex(t, orderEight))).encode()
	mixedS := new(big.Int).Mul(challenge(mixedR, public, payload), secret)
	mixedS.Add(mixedS, nonce).Mod(mixedS, groupL)
	add("Ed25519: valid only under cofactored verification", "signature", public, payload, slices.Concat(mixedR, little(mixedS)))

	// S = L exactly: zero, spelled a second way, with the R that goes with
	// S = 0 under the authority's key (R = -k·A needs k, which needs R, so
	// the signature cannot verify; the rule on S refuses it first anyway).
	add("Ed25519: S is the group order", "signature", public, payload, slices.Concat(genuine[:32], little(groupL)))

	// A MIXED-ORDER key, A = a·B + T with T of order 8: not one of the eight
	// small-order points, so it passes the key check, and its holder signs
	// under it. Two vectors, one verdict each:
	//
	//   - R of small order, chosen so that R = -k·T, with S = k·a. The
	//     cofactorless equation holds and the standard library accepts; only
	//     the rule on R refuses it;
	//   - R = r·B and a message whose challenge is a multiple of 8, so k·T
	//     vanishes and S = r + k·a satisfies the cofactorless equation: every
	//     reader ACCEPTS it. A mixed-order key is not refused (ed25519strict
	//     says why); this row holds the three readers to that one answer.
	torsion := decodePoint(t, unhex(t, orderEight))
	mixedKey := base.times(secret).add(torsion).encode()
	smallRFound, heldFound := false, false
	for n := 0; n < 1<<16 && !(smallRFound && heldFound); n++ {
		c := proto.CloneOf(session)
		c.TaskId = fmt.Sprintf("mixed-order-%d", n)
		drawn := payloadOf(c)
		for m := int64(1); m < 8 && !smallRFound; m++ {
			r := torsion.times(big.NewInt(m))
			k := challenge(r.encode(), mixedKey, drawn)
			if bytes.Equal(r.add(torsion.times(k)).encode(), unhex(t, identity)) {
				signature := slices.Concat(r.encode(), little(new(big.Int).Mod(new(big.Int).Mul(k, secret), groupL)))
				lenientLibrary("R of small order under a mixed-order key", mixedKey, drawn, signature)
				add("Ed25519: R has small order under a mixed-order key", "signature", mixedKey, drawn, signature)
				smallRFound = true
			}
		}
		if !heldFound {
			r := base.times(nonce).encode()
			if k := challenge(r, mixedKey, drawn); new(big.Int).Mod(k, big.NewInt(8)).Sign() == 0 {
				s := new(big.Int).Mul(k, secret)
				s.Add(s, nonce).Mod(s, groupL)
				lenientLibrary("a mixed-order key's own signature", mixedKey, drawn, slices.Concat(r, little(s)))
				add("Ed25519: a mixed-order key, valid without the cofactor", "", mixedKey, drawn, slices.Concat(r, little(s)))
				heldFound = true
			}
		}
	}
	if !smallRFound || !heldFound {
		t.Fatal("no drawn message gives the two mixed-order vectors")
	}

	// Non-canonical protobuf, each signed by the authority over the altered
	// bytes, so only the canonical-encoding rule can refuse it.
	signed := func(name string, altered []byte) {
		add(name, "malformed", public, altered, ed25519.Sign(signer, altered))
	}
	fields := topLevel(t, payload)
	join := func(parts []field) []byte {
		var raw []byte
		for _, part := range parts {
			raw = append(raw, part.raw...)
		}
		return raw
	}
	if !bytes.Equal(join(fields), payload) {
		t.Fatal("the payload does not split into its fields")
	}
	descriptor := session.ProtoReflect().Descriptor().Fields()
	// A field the session leaves at its default, written out explicitly in
	// its place: proto3 never encodes a default.
	written := false
	for n := 0; n < descriptor.Len() && !written; n++ {
		fd := descriptor.Get(n)
		if fd.IsList() || fd.IsMap() || session.ProtoReflect().Has(fd) {
			continue
		}
		var raw []byte
		switch fd.Kind() {
		case protoreflect.Int64Kind, protoreflect.Uint64Kind, protoreflect.Int32Kind, protoreflect.Uint32Kind, protoreflect.BoolKind:
			raw = protowire.AppendVarint(protowire.AppendTag(nil, fd.Number(), protowire.VarintType), 0)
		case protoreflect.StringKind, protoreflect.BytesKind:
			raw = protowire.AppendBytes(protowire.AppendTag(nil, fd.Number(), protowire.BytesType), nil)
		default:
			continue
		}
		explicit := append(slices.Clone(fields), field{number: fd.Number(), raw: raw})
		slices.SortStableFunc(explicit, func(a, b field) int { return int(a.number) - int(b.number) })
		signed("protobuf default value written out", join(explicit))
		written = true
	}
	if !written {
		t.Fatal("the session fixture leaves no scalar at its default")
	}
	// A varint VALUE with a redundant continuation byte (the existing
	// overlong vector lengthens a length prefix).
	for n, part := range fields {
		if part.wire != protowire.VarintType {
			continue
		}
		_, _, tagLength := protowire.ConsumeTag(part.raw)
		value := slices.Clone(part.raw[tagLength:])
		value[len(value)-1] |= 0x80
		overlong := slices.Clone(fields)
		overlong[n] = field{number: part.number, raw: slices.Concat(part.raw[:tagLength], value, []byte{0})}
		signed("protobuf overlong varint value", join(overlong))
		break
	}
	// The seal, a nested message: its own fields in reverse order, and the
	// seal written as two partial messages a parser merges into one.
	for n, part := range fields {
		if part.number != session.ProtoReflect().Descriptor().Fields().ByName("seal").Number() {
			continue
		}
		_, _, tagLength := protowire.ConsumeTag(part.raw)
		inner, _ := protowire.ConsumeBytes(part.raw[tagLength:])
		nested := topLevel(t, inner)
		if len(nested) < 2 {
			t.Fatal("the seal has fewer than two fields")
		}
		wrap := func(parts []field) []byte {
			return protowire.AppendBytes(protowire.AppendTag(nil, part.number, protowire.BytesType), join(parts))
		}
		reversed := slices.Clone(nested)
		slices.Reverse(reversed)
		reordered := slices.Clone(fields)
		reordered[n] = field{number: part.number, raw: wrap(reversed)}
		signed("protobuf nested field reordered", join(reordered))
		split := slices.Clone(fields)
		split[n] = field{number: part.number, raw: slices.Concat(wrap(nested[:1]), wrap(nested[1:]))}
		signed("protobuf message split in two", join(split))
		break
	}
	// A string holding bytes that are not UTF-8: proto3 forbids it, and a
	// parser that repairs it reads another claim than the one signed.
	for n, part := range fields {
		if part.number != session.ProtoReflect().Descriptor().Fields().ByName("task_id").Number() {
			continue
		}
		invalid := slices.Clone(fields)
		invalid[n] = field{number: part.number, raw: protowire.AppendBytes(protowire.AppendTag(nil, part.number, protowire.BytesType), []byte("task-\xff\xfe"))}
		signed("protobuf string that is not UTF-8", join(invalid))
		break
	}
	return out
}

// field is one top-level field of an encoded message, as its bytes.
type field struct {
	number protowire.Number
	wire   protowire.Type
	raw    []byte
}

func topLevel(t testing.TB, raw []byte) []field {
	t.Helper()
	var out []field
	for len(raw) > 0 {
		number, wire, tagLength := protowire.ConsumeTag(raw)
		if tagLength < 0 {
			t.Fatal("not a protobuf message")
		}
		valueLength := protowire.ConsumeFieldValue(number, wire, raw[tagLength:])
		if valueLength < 0 {
			t.Fatal("not a protobuf message")
		}
		out = append(out, field{number, wire, raw[:tagLength+valueLength]})
		raw = raw[tagLength+valueLength:]
	}
	return out
}
