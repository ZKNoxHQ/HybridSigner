// SHRINCS (draft BIP-363, shrincs-bip v0.2.0): byte-identical to the
// reference implementation and the device core, verifier, state rules.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { getScheme } from '../lib/schemes.js';
import * as S from '../lib/signers/shrincs.js';
import { shrincsSeedFromNode, slip10Ed25519 } from '../lib/derive.js';
import { concat, flip, fromHex, hex, testBytes } from '../lib/bytes.js';
import { FAST, fixture, PATH, SEED } from './helpers.js';

const shrincs = getScheme('shrincs');
const ref = fixture('shrincs_reference.json');
const msg = testBytes('shrincs-hash');

test('reference vectors (shrincs-bip @ 0870b89): public keys and stateful signatures, both shapes, with and without context', () => {
  for (const c of ref.stateful) {
    const k = S.keygen(fromHex(c.seed), { shape: c.shape, depth: c.depth });
    assert.equal(hex(k.publicKey), c.publicKey, `shape ${c.shape} depth ${c.depth}`);
    for (const s of c.signatures) {
      const ctx = fromHex(s.ctx);
      const tag = `shape ${c.shape} depth ${c.depth} ctr ${s.ctr} ctx '${s.ctx}'`;
      assert.equal(hex(k.state.key.signSf(s.ctr, fromHex(c.msg), ctx)), s.sig, tag);
      assert.ok(S.verify(k.publicKey, fromHex(c.msg), fromHex(s.sig), ctx), tag);
      assert.ok(!S.verify(k.publicKey, fromHex(c.msg), fromHex(s.sig), fromHex('ff' + s.ctx)), `${tag}: other context`);
    }
  }
});

test('reference vectors: stateless signature (deterministic and with opt_rand) verifies', () => {
  const st = ref.stateless;
  assert.equal(fromHex(st.sig).length, S.SL_SIG_SIZE);
  assert.ok(S.verify(fromHex(st.publicKey), fromHex(st.msg), fromHex(st.sig)));
  assert.ok(S.verify(fromHex(st.publicKey), fromHex(st.msg), fromHex(st.sigOptRand)));
  assert.ok(!S.verify(fromHex(st.publicKey), flip(fromHex(st.msg), 0), fromHex(st.sig)));
});

test('reference vectors: our stateless signer gives the same bytes', { skip: FAST && 'HYBRIDSIGNER_FAST' }, () => {
  const st = ref.stateless;
  const k = S.keygen(fromHex(st.seed), { shape: st.shape, depth: st.depth });
  assert.equal(hex(k.state.key.signSl(fromHex(st.msg))), st.sig);
});

test('device core (ledger-shrincs shrincs.c) gives the same bytes, if SHRINCS_HOST points to tools/host/shrincs_host', { skip: !process.env.SHRINCS_HOST }, () => {
  const seed = hex(shrincs.deriveSeed(SEED, PATH));
  const run = (...a) => {
    const r = spawnSync(process.env.SHRINCS_HOST, a);
    assert.equal(r.status, 0, r.stderr?.toString());
    return r.stdout.toString().trim();
  };
  const k = S.keygen(fromHex(seed), { shape: 0, depth: 4 });
  assert.equal(run('keygen', seed, '0', '4'), hex(k.publicKey));
  for (const ctr of [0, 3, 4]) assert.equal(run('sign', seed, '0', '4', String(ctr), hex(msg)), hex(k.state.key.signSf(ctr, msg)));
});

test('key from SLIP-0010 "SHRINCS seed" + ZKNOX-SHRINCS expansion, 48-byte pk', () => {
  assert.deepEqual(shrincs.deriveSeed(SEED, PATH), shrincsSeedFromNode(slip10Ed25519(SEED, PATH, 'SHRINCS seed')));
  const k = shrincs.deriveKey(SEED, PATH);
  assert.equal(k.publicKey.length, 48);
  assert.deepEqual(k.publicKey.subarray(0, 16), shrincs.deriveSeed(SEED, PATH).subarray(32, 48), 'pk_seed');
});

test('state (unbalanced, depth 4): 5 stateful signatures with growing paths, then stateless; the counter never repeats', { skip: FAST && 'HYBRIDSIGNER_FAST' }, () => {
  const k = shrincs.deriveKey(SEED, PATH, { shape: 0, depth: 4 });
  assert.equal(shrincs.remaining(k), 5);
  const sizes = [];
  for (let i = 0; i < 5; i++) {
    const sig = shrincs.sign(k, msg);
    assert.notEqual(sig[0], 255, 'stateful');
    assert.ok(shrincs.verify(k.publicKey, msg, sig));
    sizes.push(sig.length);
  }
  // L_1..L_4 at depth 1..4, then the last leaf at depth 4 (shrincs.h SHRINCS_SF_SIG_SIZE)
  assert.deepEqual(sizes, [1, 2, 3, 4, 4].map(S.sfSigSize));
  assert.equal(shrincs.remaining(k), 0);
  const sl = shrincs.sign(k, msg);
  assert.equal(sl[0], 255);
  assert.equal(sl.length, S.SL_SIG_SIZE);
  assert.ok(shrincs.verify(k.publicKey, msg, sl));
});

test('state (balanced, depth 2): 4 leaves in order', () => {
  const k = S.keygen(testBytes('shrincs-bal', 48), { shape: 1, depth: 2 });
  const seen = new Set();
  for (let i = 0; i < 4; i++) {
    const sig = S.sign(k.state, msg);
    assert.equal(sig[0], 253);
    assert.equal(sig[17], i, 'leaf index');
    seen.add(hex(sig));
    assert.ok(S.verify(k.publicKey, msg, sig));
  }
  assert.equal(seen.size, 4);
  assert.equal(k.state.ctr, 4);
});

test('the counter is spent before the signature exists', () => {
  const k = S.keygen(testBytes('shrincs-burn', 48), { shape: 0, depth: 2 });
  const key = k.state.key;
  k.state.key = { shape: key.shape, depth: key.depth, signSf() { throw new Error('power cut'); } };
  assert.throws(() => S.sign(k.state, msg), /power cut/);
  k.state.key = key;
  assert.equal(k.state.ctr, 1);
  assert.equal(S.sign(k.state, msg)[0], 254 - 1, 'next leaf: L_2 at height 253');
});

test('unsupported FXMSS structures are refused', () => {
  const seed = testBytes('shrincs-struct', 48);
  for (const [shape, depth] of [[0, 0], [0, 33], [1, 0], [1, 13], [2, 4]]) {
    assert.throws(() => S.keygen(seed, { shape, depth }), `${shape}/${depth}`);
  }
  assert.throws(() => S.keygen(seed.subarray(1)));
});

test('rejections: message, indicator, R, index, counter, chains, path, lengths, key', () => {
  const k = S.keygen(testBytes('shrincs-rej', 48), { shape: 0, depth: 3 });
  S.sign(k.state, msg);
  const sig = S.sign(k.state, msg); // L_2, depth 2
  assert.ok(S.verify(k.publicKey, msg, sig));
  assert.ok(!S.verify(k.publicKey, flip(msg, 31), sig));
  for (const [name, i] of [['indicator', 0], ['R', 5], ['index', 17], ['counter', 19], ['chain', 40], ['path', sig.length - 1]]) {
    assert.ok(!S.verify(k.publicKey, msg, flip(sig, i)), name);
  }
  const outOfRange = Uint8Array.from(sig);
  outOfRange[17] = 4; // index 4 at depth 2
  assert.ok(!S.verify(k.publicKey, msg, outOfRange));
  assert.ok(!S.verify(k.publicKey, msg, sig.subarray(0, sig.length - 16)));
  assert.ok(!S.verify(k.publicKey, msg, concat(sig, new Uint8Array(16))));
  assert.ok(!S.verify(k.publicKey, msg, new Uint8Array(0)));
  assert.ok(!S.verify(k.publicKey.subarray(1), msg, sig));
  assert.ok(!S.verify(flip(k.publicKey, 40), msg, sig), 'other sf_root');
  const st = ref.stateless;
  assert.ok(!S.verify(fromHex(st.publicKey), fromHex(st.msg), fromHex(st.sig).subarray(1)));
  assert.ok(!S.verify(fromHex(st.publicKey), fromHex(st.msg), flip(fromHex(st.sig), 3000)));
  assert.ok(!S.verify(flip(fromHex(st.publicKey), 40), fromHex(st.msg), fromHex(st.sig)), 'stateless is bound to sf_root');
});
