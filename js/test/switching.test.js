// Switching signers, hybrid signatures, and the registry that lets a new
// curve be added later.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { p521 } from '@noble/curves/nist.js';
import { BUILTIN_SCHEMES, getScheme, listSchemes, registerScheme, schemeByWire, unregisterScheme } from '../lib/schemes.js';
import { HybridSigner, verifyBundle } from '../lib/hybrid-signer.js';
import { slip10Ed25519 } from '../lib/derive.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concat, hex, testBytes } from '../lib/bytes.js';
import { PATH, ETH_PATH, SEED, SPECULOS_MNEMONIC } from './helpers.js';

const hash = testBytes('switch-hash');
const PQ = BUILTIN_SCHEMES.filter((id) => id !== 'ecdsa-secp256k1');

test('registry: every scheme, with its wire code (P1 classical, P2 post-quantum)', () => {
  assert.deepEqual(listSchemes().map((s) => s.id), BUILTIN_SCHEMES);
  const codes = Object.fromEntries(listSchemes().map((s) => [s.id, `${s.wire.role}:${s.wire.code}`]));
  assert.deepEqual(codes, {
    'ecdsa-secp256k1': 'classical:0', 'ml-dsa-44': 'pq:0', 'ml-dsa-65': 'pq:1', 'ml-dsa-87': 'pq:2',
    'falcon-512': 'pq:16', 'falcon-1024': 'pq:17', hss: 'pq:32', shrincs: 'pq:48',
  });
  for (const s of listSchemes()) assert.equal(schemeByWire(s.wire.role, s.wire.code).id, s.id);
  assert.deepEqual(listSchemes({ stateful: true }).map((s) => s.id), ['hss', 'shrincs']);
  assert.throws(() => getScheme('ml-dsa-128'), /unknown scheme/);
  assert.throws(() => schemeByWire('pq', 0x99));
  assert.throws(() => getScheme('hss').sign = null, TypeError, 'entries are frozen');
});

test('switching: one signer, every scheme in turn, each signature verifies only under its own scheme', () => {
  const signer = new HybridSigner({ mnemonic: SPECULOS_MNEMONIC });
  const out = [];
  for (const id of PQ) {
    signer.use(id);
    assert.equal(signer.scheme.id, id);
    const r = signer.sign(PATH, hash);
    assert.equal(r.scheme, id);
    assert.ok(verifyBundle(hash, r), id);
    out.push(r);
  }
  for (const a of out) {
    for (const b of out) {
      if (a === b) continue;
      assert.ok(!getScheme(b.scheme).verify(b.publicKey, hash, a.signature), `${a.scheme} signature accepted by ${b.scheme}`);
    }
  }
  assert.throws(() => signer.use('rsa'), /unknown scheme/);
  assert.equal(signer.scheme.id, PQ.at(-1), 'a failed switch keeps the current scheme');
});

test('switching back and forth gives the same keys (derivation is per scheme, not per session)', () => {
  const signer = new HybridSigner({ seed: SEED });
  const first = Object.fromEntries(PQ.map((id) => [id, hex(signer.use(id).getPublicKey(PATH))]));
  const again = new HybridSigner({ seed: SEED, scheme: 'shrincs' });
  for (const id of [...PQ].reverse()) assert.equal(hex(again.use(id).getPublicKey(PATH)), first[id], id);
  // per-call override without switching
  assert.equal(hex(again.use('ml-dsa-44').getPublicKey(PATH, { scheme: 'falcon-512' })), first['falcon-512']);
  assert.equal(again.scheme.id, 'ml-dsa-44');
});

test('one path, one independent key per scheme (distinct SLIP-0010 HMAC keys)', () => {
  const signer = new HybridSigner({ seed: SEED });
  const seeds = PQ.map((id) => hex(getScheme(id).deriveSeed(SEED, PATH)));
  assert.equal(new Set(seeds).size, PQ.length);
  for (const id of PQ) assert.ok(!seeds.includes(hex(slip10Ed25519(SEED, PATH).key)), id);
  const pks = PQ.map((id) => hex(signer.getPublicKey(PATH, { scheme: id })));
  assert.equal(new Set(pks).size, PQ.length);
});

for (const id of PQ) {
  test(`hybrid ECDSA secp256k1 + ${id} over one hash`, () => {
    const signer = new HybridSigner({ seed: SEED, scheme: id });
    const b = signer.signHybrid(ETH_PATH, hash);
    assert.equal(b.classical.scheme, 'ecdsa-secp256k1');
    assert.equal(b.pq.scheme, id);
    assert.ok(verifyBundle(hash, b));
    // ECDSA uses the raw path, the PQ half its hardened twin
    assert.deepEqual(b.classical.publicKey, getScheme('ecdsa-secp256k1').deriveKey(SEED, ETH_PATH).publicKey);
    // either half wrong -> the bundle fails
    const other = testBytes('other-hash');
    assert.ok(!verifyBundle(hash, { ...b, classical: { ...b.classical, der: signer.signHybrid(ETH_PATH, other).classical.der } }));
    assert.ok(!verifyBundle(hash, { ...b, pq: { ...b.pq, signature: signer.sign(ETH_PATH, other).signature } }));
    assert.ok(!verifyBundle(other, b));
  });
}

test('stateful schemes keep their counter across switches', () => {
  const signer = new HybridSigner({ seed: SEED, scheme: 'hss' });
  const p = "m/44'/1'/0'/0'/42'";
  assert.equal(signer.remaining(p), 1024);
  signer.sign(p, hash);
  signer.use('ml-dsa-65').sign(p, hash);
  assert.equal(signer.remaining(p), Infinity);
  signer.use('shrincs').sign(p, hash, { structure: { shape: 0, depth: 2 } });
  assert.equal(signer.remaining(p, { structure: { shape: 0, depth: 2 } }), 2);
  signer.use('hss').sign(p, hash);
  assert.equal(signer.remaining(p), 1022);
});

test('extensibility: a future ECC scheme (here P-521) plugs in as classical code 0x01 and pairs with any PQ scheme', () => {
  const ecdsaP521 = {
    id: 'ecdsa-p521', name: 'ECDSA P-521', family: 'ecc', curve: 'p521', stateful: false,
    deriveKey(seed, path) {
      // illustration only: a real curve would get its own derivation rule in the spec
      const n = slip10Ed25519(seed, path, 'P-521 test seed');
      const sk = p521.utils.randomSecretKey(concat(sha512(n.key), sha512(n.chainCode)).subarray(0, 99));
      return { secretKey: sk, publicKey: p521.getPublicKey(sk) };
    },
    sign(key, h) { return p521.sign(h, key.secretKey, { prehash: false, format: 'der' }); },
    verify(pk, h, der) { try { return p521.verify(der, h, pk, { prehash: false, format: 'der' }); } catch { return false; } },
  };
  try {
    registerScheme(ecdsaP521, { role: 'classical', code: 0x01 });
    assert.throws(() => registerScheme({ ...ecdsaP521, id: 'dup' }, { role: 'classical', code: 0x01 }), /already used/);
    assert.throws(() => registerScheme(ecdsaP521, { role: 'classical', code: 0x02 }), /already registered/);
    assert.throws(() => registerScheme({ id: 'x' }, { role: 'pq', code: 0x50 }), /lacks/);
    const signer = new HybridSigner({ seed: SEED, scheme: 'falcon-512', classical: 'ecdsa-p521' });
    const b = signer.signHybrid(PATH, hash);
    assert.equal(b.classical.scheme, 'ecdsa-p521');
    assert.deepEqual(b.classical.publicKey, ecdsaP521.deriveKey(SEED, PATH).publicKey, 'deterministic');
    assert.ok(verifyBundle(hash, b));
    assert.throws(() => signer.useClassical('ml-dsa-44'), /not a classical/);
  } finally {
    unregisterScheme('ecdsa-p521');
  }
});
