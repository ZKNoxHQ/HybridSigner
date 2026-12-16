// Falcon-512 / Falcon-1024: the device wire format (raw), the standard
// encodings, an independent verifier checked against noble and PQClean.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getScheme } from '../lib/schemes.js';
import {
  decodeCompressedSig, decodeRawSig, decodeStdPk, encodeRawPk, encodeRawSig, hashToPoint, verifyDecoded, NONCE_LEN, Q,
} from '../lib/signers/falcon.js';
import { slip10Ed25519 } from '../lib/derive.js';
import { flip, fromHex, testBytes } from '../lib/bytes.js';
import { fixture, PATH, SEED } from './helpers.js';

const hash = testBytes('falcon-hash');

test('PQClean Falcon-1024 KATs verify (standard pk, detached compressed signature)', () => {
  const f = getScheme('falcon-1024');
  const { vectors } = fixture('falcon1024_pqclean.json');
  for (const [i, v] of vectors.entries()) {
    const pk = fromHex(v.pk_hex), sig = fromHex(v.sm_hex), msg = fromHex(v.msg_hex);
    assert.ok(f.verify(pk, msg, sig), `KAT ${i}`);
    assert.ok(f.verifyNoble(pk, msg, sig), `KAT ${i} (noble)`);
    // the same values in the device format
    const { nonce, s2 } = decodeCompressedSig(sig, 10);
    assert.ok(f.verify(encodeRawPk(decodeStdPk(pk, 10)), msg, encodeRawSig(nonce, s2)), `KAT ${i} raw`);
    assert.ok(!f.verify(pk, flip(msg, 0), sig), `KAT ${i} other message`);
  }
});

for (const [id, logn] of [['falcon-512', 9], ['falcon-1024', 10]]) {
  const f = getScheme(id);
  const n = 1 << logn;

  test(`${id}: device format sizes, derivation label`, () => {
    assert.equal(f.sizes.publicKey, 2 * n);
    assert.equal(f.sizes.signature, NONCE_LEN + 2 * n);
    assert.equal(f.derivation.hmacKey, `Falcon-${n} seed`);
    assert.deepEqual(f.deriveSeed(SEED, PATH), slip10Ed25519(SEED, PATH, `Falcon-${n} seed`).key);
    const k = f.deriveKey(SEED, PATH);
    assert.equal(k.publicKey.length, 2 * n);
    assert.deepEqual(k.publicKey, f.deriveKey(SEED, PATH).publicKey, 'deterministic');
  });

  test(`${id}: sign / verify, raw and compressed, both verifiers agree`, () => {
    const k = f.deriveKey(SEED, PATH);
    for (let i = 0; i < 5; i++) {
      const h = testBytes(`${id}-${i}`);
      const raw = f.sign(k, h);
      const comp = f.sign(k, h, { format: 'compressed' });
      assert.equal(raw.length, NONCE_LEN + 2 * n);
      assert.ok(f.verify(k.publicKey, h, raw));
      assert.ok(f.verify(k.stdPublicKey, h, comp));
      assert.ok(f.verifyNoble(k.stdPublicKey, h, comp));
      // raw <-> compressed carry the same (nonce, s2)
      const a = decodeCompressedSig(comp, logn);
      assert.ok(f.verify(k.publicKey, h, encodeRawSig(a.nonce, a.s2)));
    }
  });

  test(`${id}: hashToPoint samples n coefficients < q`, () => {
    const c = hashToPoint(new Uint8Array(40), hash, logn);
    assert.equal(c.length, n);
    assert.ok(c.every((x) => x < Q));
    assert.notDeepEqual(c, hashToPoint(new Uint8Array(40).fill(1), hash, logn));
  });

  test(`${id}: rejections (hash, nonce, s2, key, norm bound, encodings)`, () => {
    const k = f.deriveKey(SEED, PATH);
    const raw = f.sign(k, hash);
    assert.ok(!f.verify(k.publicKey, flip(hash, 5), raw));
    assert.ok(!f.verify(k.publicKey, hash, flip(raw, 3)), 'nonce');
    assert.ok(!f.verify(f.deriveKey(SEED, "m/44'/1'/0'/0'/1'").publicKey, hash, raw), 'other key');
    // s2 scaled: same direction, norm far above the bound
    const { nonce, s2 } = decodeRawSig(raw, logn);
    const big = Int16Array.from(s2, (v) => v * 8);
    assert.ok(!f.verify(k.publicKey, hash, encodeRawSig(nonce, big)));
    // a zero s2 gives s1 = c, whose norm is way above the bound
    assert.ok(!verifyDecoded(hashToPoint(nonce, hash, logn), new Int16Array(n), decodeStdPk(k.stdPublicKey, logn), logn));
    // lengths and coefficient ranges
    assert.ok(!f.verify(k.publicKey, hash, raw.subarray(1)));
    assert.ok(!f.verify(k.publicKey.subarray(2), hash, raw));
    const badPk = Uint8Array.from(k.publicKey);
    badPk[0] = 0xff; badPk[1] = 0xff; // coefficient 65535 >= q
    assert.ok(!f.verify(badPk, hash, raw));
    const comp = f.sign(k, hash, { format: 'compressed' });
    assert.ok(!f.verify(k.stdPublicKey, hash, flip(comp, 0, 4)), 'header');
    assert.ok(!f.verify(k.stdPublicKey, hash, Uint8Array.of(...comp, 1)), 'trailing byte');
  });
}

test('Falcon-512 and Falcon-1024 keys of one path are independent', () => {
  const a = getScheme('falcon-512'), b = getScheme('falcon-1024');
  assert.notDeepEqual(a.deriveSeed(SEED, PATH), b.deriveSeed(SEED, PATH));
  const sig = a.sign(a.deriveKey(SEED, PATH), hash);
  assert.ok(!b.verify(b.deriveKey(SEED, PATH).publicKey, hash, sig));
});
