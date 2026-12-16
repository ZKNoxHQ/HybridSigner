// ECDSA secp256k1, the classical half.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { getScheme } from '../lib/schemes.js';
import { bip32Secp256k1 } from '../lib/derive.js';
import { flip, testBytes } from '../lib/bytes.js';
import { ETH_PATH, PATH, SEED } from './helpers.js';

const ecdsa = getScheme('ecdsa-secp256k1');
const hash = testBytes('ecdsa-hash');

test('key = BIP32 secp256k1 at the raw path, uncompressed 65-byte public key', () => {
  const k = ecdsa.deriveKey(SEED, ETH_PATH);
  assert.deepEqual(k.secretKey, bip32Secp256k1(SEED, ETH_PATH).privateKey);
  assert.equal(k.publicKey.length, 65);
  assert.equal(k.publicKey[0], 0x04);
  assert.notDeepEqual(k.publicKey, ecdsa.deriveKey(SEED, PATH).publicKey);
});

test('sign / verify, deterministic (RFC 6979), DER, low-S', () => {
  const k = ecdsa.deriveKey(SEED, ETH_PATH);
  const der = ecdsa.sign(k, hash);
  assert.deepEqual(der, ecdsa.sign(k, hash));
  assert.equal(der[0], 0x30);
  assert.ok(ecdsa.verify(k.publicKey, hash, der));
  assert.ok(!secp256k1.Signature.fromBytes(der, 'der').hasHighS());
});

test('recovery bit recovers the public key (what the device returns beside the DER)', () => {
  const k = ecdsa.deriveKey(SEED, ETH_PATH);
  for (let i = 0; i < 8; i++) {
    const h = testBytes(`ecdsa-rec-${i}`);
    const { der, v, compact } = ecdsa.signRecoverable(k, h);
    assert.ok(v === 0 || v === 1);
    assert.deepEqual(der, ecdsa.sign(k, h));
    assert.deepEqual(ecdsa.recoverPublicKey(h, compact, v), secp256k1.getPublicKey(k.secretKey, true));
  }
});

test('rejections: other hash, other key, tampered signature, high-S twin, wrong hash length', () => {
  const k = ecdsa.deriveKey(SEED, ETH_PATH);
  const der = ecdsa.sign(k, hash);
  assert.ok(!ecdsa.verify(k.publicKey, flip(hash, 0), der));
  assert.ok(!ecdsa.verify(ecdsa.deriveKey(SEED, PATH).publicKey, hash, der));
  assert.ok(!ecdsa.verify(k.publicKey, hash, flip(der, der.length - 1)));
  const sig = secp256k1.Signature.fromBytes(der, 'der');
  const highS = new secp256k1.Signature(sig.r, secp256k1.Point.CURVE().n - sig.s).toBytes('der');
  assert.ok(!ecdsa.verify(k.publicKey, hash, highS), 'malleated high-S signature accepted');
  assert.ok(!ecdsa.verify(k.publicKey, hash.subarray(0, 31), der));
  assert.throws(() => ecdsa.sign(k, new Uint8Array(33)));
});
