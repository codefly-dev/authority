// The strict Ed25519 rule of the TypeScript client, held to the same cases as
// Go's ed25519strict (libraries/delivery/go/ed25519strict) and Python's
// ed25519_strict.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { create } from '@bufbuild/protobuf';
import { checkPublicKey, checkSignature, strictVerify } from '../dist/ed25519-strict.js';
import { Unauthenticated, authenticateToken, trustFromKeys } from '../dist/work-context.js';
import { admissionKeys, checkCall, signedBy } from '../dist/hop-call.js';
import { KeysResponseSchema, PublicKeySchema } from '../dist/src/gen/host/authority/v1/authority_pb.js';

const P = 2n ** 255n - 19n, L = 2n ** 252n + 27742317777372353535851937790883648493n;
const hex = s => new Uint8Array(Buffer.from(s, 'hex'));
const little = v => { const out = new Uint8Array(32); for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; };
const IDENTITY = hex('0100000000000000000000000000000000000000000000000000000000000000');
const SMALL_ORDER = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
];
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 7)]), format: 'der', type: 'pkcs8' });
const PUBLIC = new Uint8Array(Buffer.from(createPublicKey(privateKey).export({ format: 'jwk' }).x, 'base64url'));
const anyone = Buffer.concat([IDENTITY, Buffer.alloc(32)]);

test('every point of small order is refused as a key and as R', () => {
  for (const encoded of SMALL_ORDER) {
    assert.equal(checkPublicKey(hex(encoded)), 'the public key is a point of small order', encoded);
    assert.equal(strictVerify(hex(encoded), Buffer.from('m'), anyone), false);
    assert.equal(checkSignature(Buffer.concat([hex(encoded), Buffer.alloc(32)])), false);
  }
});

test('every non-canonical encoding is refused', () => {
  for (let extra = 0n; extra < 19n; extra++) {
    for (const signBit of [0, 0x80]) {
      const encoded = little(P + extra);
      encoded[31] |= signBit;
      assert.equal(checkPublicKey(encoded), 'the public key is not a canonical encoding');
      assert.equal(checkSignature(Buffer.concat([encoded, Buffer.alloc(32)])), false);
    }
  }
});

test('a key that is no point or not 32 bytes is refused', () => {
  let off = 0, on = 0;
  for (let y = 2n; y < 200n; y++) {
    const answer = checkPublicKey(little(y));
    if (answer === 'the public key is not a point on the curve') off++;
    else if (answer === undefined) on++;
  }
  assert.ok(off > 50 && on > 50 && off + on === 198, `${off} off the curve, ${on} on it`);
  for (const size of [0, 31, 33, 64]) assert.equal(checkPublicKey(new Uint8Array(size)), 'a public key is 32 bytes');
});

test('honest keys and signatures pass, and S is held below the order', () => {
  const message = Buffer.from('a message'), signature = sign(null, message, privateKey);
  assert.equal(checkPublicKey(PUBLIC), undefined);
  assert.equal(strictVerify(PUBLIC, message, signature), true);
  assert.equal(strictVerify(PUBLIC, Buffer.from('another'), signature), false);
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(signature[i]);
  assert.equal(strictVerify(PUBLIC, message, Buffer.concat([signature.subarray(0, 32), little(s + L)])), false);
  assert.equal(checkSignature(Buffer.concat([signature.subarray(0, 32), little(L)])), false);
  assert.equal(checkSignature(signature.subarray(0, 63)), false);
});

test('a small-order key is refused where it enters and admits nothing', () => {
  for (const encoded of SMALL_ORDER) {
    const key = hex(encoded);
    assert.throws(() => trustFromKeys(create(KeysResponseSchema, { issuer: 'i', keys: [create(PublicKeySchema, { keyId: 'k', algorithm: 'Ed25519', publicKey: key })] })),
      e => e instanceof Unauthenticated && e.code === 'invalid_key');
    assert.throws(() => authenticateToken('AA.AA', 'module', { issuer: 'i', keys: new Map([['k', key]]) }),
      e => e instanceof Unauthenticated && e.code === 'invalid_key');
    assert.throws(() => admissionKeys(create(KeysResponseSchema, { issuer: 'i', admissionKeys: [create(PublicKeySchema, { keyId: 'h', algorithm: 'Ed25519', purpose: 'hop-admission', publicKey: key })] })),
      e => e instanceof Unauthenticated && e.code === 'invalid_key');
    // The admission anyone can write: R the identity, S zero.
    const token = 'synthetic-context', digest = createHash('sha256').update(token).digest('hex');
    for (let n = 0; n < 64; n++) {
      const payload = Buffer.from(JSON.stringify(['codefly-hop-v1', '/pkg.Service/Read', 'module', digest, 'ef'.repeat(31) + n.toString(16).padStart(2, '0'), 1700000000, 1700000030]));
      const pairs = [['x-codefly-hop-proof', payload.toString('base64url') + '.' + anyone.toString('base64url')], ['x-codefly-work-context', token], ['x-codefly-hop-context', digest]];
      assert.equal(signedBy(pairs, [encoded]), '');
      assert.throws(() => checkCall(pairs, encoded, '/pkg.Service/Read', 'module', 1700000000000), e => e instanceof Unauthenticated && e.code === 'stamp_proof');
    }
  }
});
