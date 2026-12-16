// HSS (2 x LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2): byte-identical to the
// device core, an RFC 8554 verifier, and the one-time-signature state rules.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { getScheme } from '../lib/schemes.js';
import * as H from '../lib/signers/hss.js';
import { slip10Ed25519 } from '../lib/derive.js';
import { concat, flip, fromHex, hex, readU32, testBytes, u32 } from '../lib/bytes.js';
import { FAST, fixture, PATH, SEED } from './helpers.js';

const hss = getScheme('hss');
const msg = testBytes('hss-hash');

test('same bytes as the device core (ledger-hss hss_core.c on the host): pk and signatures 0, 1, 31, 32, 33, 1023', () => {
  const f = fixture('hss_device_core.json');
  const k = H.keygen(fromHex(f.seed));
  assert.equal(hex(k.publicKey), f.publicKey);
  for (const { q, sig } of f.signatures) {
    k.state.q = q; // jump: test vector only
    const mine = H.sign(k.state, fromHex(f.msg));
    assert.equal(hex(mine), sig, `q = ${q}`);
    assert.ok(H.verify(k.publicKey, fromHex(f.msg), mine));
    assert.equal(H.signatureIndex(mine), q);
  }
});

test('independent verifier (pyhsslms) accepts our signatures, if HSS_PYTHON points to a python with pyhsslms', { skip: !process.env.HSS_PYTHON }, () => {
  const k = hss.deriveKey(SEED, PATH);
  const items = [0, 1, 2].map((i) => ({ msg: hex(testBytes(`hss-py-${i}`)), sig: hex(hss.sign(k, testBytes(`hss-py-${i}`))) }));
  items.push({ msg: hex(testBytes('other')), sig: items[0].sig });
  const r = spawnSync(process.env.HSS_PYTHON, ['-I', new URL('../tools/hss_pyhsslms_check.py', import.meta.url).pathname], {
    input: JSON.stringify({ publicKey: hex(k.publicKey), items }),
  });
  assert.equal(r.status, 0, r.stderr?.toString());
  assert.deepEqual(JSON.parse(r.stdout), [true, true, true, false]);
});

test('key from SLIP-0010 "HSS seed", sizes and encodings (RFC 8554)', () => {
  assert.deepEqual(hss.deriveSeed(SEED, PATH), slip10Ed25519(SEED, PATH, 'HSS seed').key);
  const k = hss.deriveKey(SEED, PATH);
  assert.equal(k.publicKey.length, 52);
  assert.equal(readU32(k.publicKey, 0), 2); // L
  assert.equal(readU32(k.publicKey, 4), 0x0a); // LMS_SHA256_M24_H5
  assert.equal(readU32(k.publicKey, 8), 0x06); // LMOTS_SHA256_N24_W2
  assert.deepEqual(k.publicKey, hss.deriveKey(SEED, PATH).publicKey);
  const sig = hss.sign(k, msg);
  assert.equal(sig.length, 5212);
  assert.ok(hss.verify(k.publicKey, msg, sig));
});

test('state: every signature uses the next index, never one twice; across the bottom-tree change', () => {
  const k = hss.deriveKey(SEED, PATH);
  const n = 34;
  const sigs = [];
  for (let i = 0; i < n; i++) {
    assert.equal(hss.remaining(k), 1024 - i);
    sigs.push(hss.sign(k, msg));
    assert.equal(H.signatureIndex(sigs[i]), i);
    assert.ok(hss.verify(k.publicKey, msg, sigs[i]));
  }
  // the same message signed twice gives two different one-time keys
  assert.notDeepEqual(sigs[0], sigs[1]);
  // bottom trees 0 and 1 differ, the top tree signs each
  assert.notDeepEqual(sigs[31].subarray(4 + 2580, 4 + 2580 + 48), sigs[32].subarray(4 + 2580, 4 + 2580 + 48));
});

test('exhaustion after 1024 signatures', { skip: FAST && 'HYBRIDSIGNER_FAST' }, () => {
  const k = H.keygen(testBytes('hss-exhaust'));
  let last;
  for (let i = 0; i < 1024; i++) last = H.sign(k.state, testBytes(`m${i}`));
  assert.equal(H.signatureIndex(last), 1023);
  assert.ok(H.verify(k.publicKey, testBytes('m1023'), last));
  assert.equal(H.remaining(k.state), 0);
  assert.throws(() => H.sign(k.state, msg), /exhausted/);
  assert.throws(() => H.sign(k.state, msg), /exhausted/);
});

test('a failed signature still spends its index (a cut burns a leaf, never reuses one)', () => {
  const k = H.keygen(testBytes('hss-burn'));
  const st = k.state;
  const orig = st.top;
  st.top = null; // make the bottom-tree certification throw mid-signature
  assert.throws(() => H.sign(st, msg));
  st.top = orig;
  assert.equal(st.q, 1);
  const s = H.sign(st, msg);
  assert.equal(H.signatureIndex(s), 1);
  assert.ok(H.verify(k.publicKey, msg, s));
});

test('rejections: message, every field of the signature, other key, lengths', () => {
  const k = hss.deriveKey(SEED, PATH);
  const sig = hss.sign(k, msg);
  assert.ok(!hss.verify(k.publicKey, flip(msg, 0), sig));
  assert.ok(!hss.verify(hss.deriveKey(SEED, "m/44'/1'/0'/0'/1'").publicKey, msg, sig));
  const at = {
    Nspk: 0, q0: 4, otsType0: 8, C0: 12, y0: 40, lmsType0: 4 + 4 + 2452, path0: 4 + 4 + 2452 + 4,
    pub1Type: 4 + 2580, pub1I: 4 + 2580 + 8, pub1Root: 4 + 2580 + 24,
    q1: 4 + 2580 + 48, C1: 4 + 2580 + 48 + 8, y1: 4 + 2580 + 48 + 40, path1: 5212 - 4,
  };
  for (const [name, off] of Object.entries(at)) assert.ok(!hss.verify(k.publicKey, msg, flip(sig, off + 3)), name);
  // leaf number out of range
  const bad = Uint8Array.from(sig);
  bad.set(u32(32), at.q1);
  assert.ok(!hss.verify(k.publicKey, msg, bad));
  assert.ok(!hss.verify(k.publicKey, msg, sig.subarray(0, 5211)));
  assert.ok(!hss.verify(k.publicKey, msg, concat(sig, new Uint8Array(1))));
  assert.ok(!hss.verify(concat(u32(1), k.publicKey.subarray(4)), msg, sig), 'L = 1');
  assert.ok(!hss.verify(k.publicKey.subarray(0, 51), msg, sig));
});

test('a signature of another bottom tree cannot be spliced in', () => {
  const k = hss.deriveKey(SEED, "m/44'/1'/0'/0'/7'");
  for (let i = 0; i < 32; i++) hss.sign(k, msg);
  const s32 = hss.sign(k, msg); // bottom tree 1
  const k2 = hss.deriveKey(SEED, "m/44'/1'/0'/0'/8'");
  const s0 = hss.sign(k2, msg); // other key, bottom tree 0
  // tree signature of key 1 with the message part of key 2
  const spliced = concat(s32.subarray(0, 4 + 2580 + 48), s0.subarray(4 + 2580 + 48));
  assert.ok(!hss.verify(k.publicKey, msg, spliced));
});
