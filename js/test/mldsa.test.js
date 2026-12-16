// ML-DSA-44 / 65 / 87 (FIPS 204).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getScheme } from '../lib/schemes.js';
import { slip10Ed25519 } from '../lib/derive.js';
import { flip, fromHex, hex, sha256, testBytes } from '../lib/bytes.js';
import { fixture, PATH, ETH_PATH, SEED } from './helpers.js';

const LEVELS = [
  { id: 'ml-dsa-44', pk: 1312, sig: 2420 },
  { id: 'ml-dsa-65', pk: 1952, sig: 3309 },
  { id: 'ml-dsa-87', pk: 2592, sig: 4627 },
];
const hash = testBytes('mldsa-hash');

test('ACVP keyGen vectors: seed -> (pk, sk), all three parameter sets', () => {
  const { vectors } = fixture('mldsa_acvp_keygen.json');
  assert.equal(vectors.length, 9);
  for (const v of vectors) {
    const s = getScheme(v.parameterSet.toLowerCase());
    const k = s.keygen(fromHex(v.seed));
    assert.equal(hex(k.publicKey), v.pk.toLowerCase(), `${v.parameterSet} tcId ${v.tcId}`);
    assert.equal(hex(sha256(k.secretKey)), v.skSha256, `${v.parameterSet} tcId ${v.tcId} sk`);
  }
});

for (const L of LEVELS) {
  const s = getScheme(L.id);

  test(`${L.id}: key = KeyGen_internal(SLIP-0010 "${s.derivation.hmacKey}"), sizes`, () => {
    const k = s.deriveKey(SEED, PATH);
    assert.deepEqual(k.publicKey, s.keygen(slip10Ed25519(SEED, PATH, s.derivation.hmacKey).key).publicKey);
    assert.equal(k.publicKey.length, L.pk);
    assert.equal(s.sizes.signature, L.sig);
    // a non-hardened path gives the key of its hardened twin (device behaviour)
    assert.deepEqual(s.deriveKey(SEED, ETH_PATH).publicKey, s.deriveKey(SEED, "m/44'/60'/0'/0'/0'").publicKey);
  });

  test(`${L.id}: sign / verify a 32-byte hash (pure, empty context), hedged and deterministic`, () => {
    const k = s.deriveKey(SEED, PATH);
    const hedged = s.sign(k, hash);
    assert.equal(hedged.length, L.sig);
    assert.ok(s.verify(k.publicKey, hash, hedged));
    const d1 = s.sign(k, hash, { deterministic: true });
    assert.deepEqual(d1, s.sign(k, hash, { deterministic: true }));
    assert.notDeepEqual(hedged, s.sign(k, hash));
    assert.ok(s.verify(k.publicKey, hash, d1));
  });

  test(`${L.id}: rejections (hash, key, signature bits, lengths)`, () => {
    const k = s.deriveKey(SEED, PATH);
    const sig = s.sign(k, hash);
    assert.ok(!s.verify(k.publicKey, flip(hash, 31, 7), sig));
    assert.ok(!s.verify(s.deriveKey(SEED, "m/44'/1'/0'/0'/1'").publicKey, hash, sig));
    for (const i of [0, 31, 100, sig.length - 90, sig.length - 1]) assert.ok(!s.verify(k.publicKey, hash, flip(sig, i)), `bit flip at ${i}`);
    assert.ok(!s.verify(k.publicKey, hash, sig.subarray(1)));
    assert.ok(!s.verify(k.publicKey, hash, new Uint8Array(L.sig)));
    assert.ok(!s.verify(k.publicKey.subarray(1), hash, sig));
    assert.throws(() => s.sign(k, new Uint8Array(31)));
  });
}

test('the three levels are independent: same path, unrelated keys, no cross-verification', () => {
  const sigs = LEVELS.map((L) => {
    const s = getScheme(L.id);
    const k = s.deriveKey(SEED, PATH);
    return { s, k, sig: s.sign(k, hash) };
  });
  // rho (first 32 bytes of pk) differs
  assert.equal(new Set(sigs.map((x) => hex(x.k.publicKey.subarray(0, 32)))).size, 3);
  for (const a of sigs) for (const b of sigs) if (a !== b) assert.ok(!a.s.verify(b.k.publicKey, hash, a.sig));
});
