// Device tests, SHRINCS (PQ 0x30): the slot = the reference keygen, stateful leaves byte-equal
// to the reference, forced stateless, the stateless fallback, stateless-only slots, 6A84 when
// the 4 slots are full. Targets and options: test/device-setup.js.
//
// A slot is never re-created and its counter never goes back (App Storage, kept across app
// updates): once the 4 leaves of the test slot are spent, every signature below is the slow
// stateless one (about a minute on a Nano S+).
import { test } from 'node:test';
import * as SHRINCS from '../lib/signers/shrincs.js';
import { FLAGS, INS, SIGN_OPTS, SW } from '../lib/device/protocol.js';
import { SEED, SHRINCS_PATH, SLOW, T, assert, dev, getScheme, hex, shrincsParams, signData, signingTests, sw, testBytes } from './device-setup.js';

const STRUCT = { shape: 0, depth: 3 }; // unbalanced, 4 one-time signatures
let pk;
let host; // the host twin of the slot (same seed, same structure)

test(`${T} SHRINCS key: a new slot needs approval, slot = reference keygen, existing slot reused, capacity 4`, async () => {
  pk = await dev.client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(STRUCT.shape, STRUCT.depth) });
  host = SHRINCS.keygen(getScheme('shrincs').deriveSeed(SEED, SHRINCS_PATH), STRUCT);
  assert.equal(hex(pk), hex(host.publicKey), 'SHRINCS slot = host');
  assert.equal(hex(await dev.client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(0, 3) })), hex(pk), 'existing slot');
  const info = await dev.client.pqInfo('shrincs', SHRINCS_PATH);
  assert.equal(info.capacity, 4);
  host.state.ctr = info.next;
});

signingTests('shrincs', {
  pk: () => pk,
  check: (signature, before, h) => {
    if (before.next < before.capacity) {
      assert.equal(hex(signature), hex(host.state.key.signSf(before.next, h)), 'SHRINCS: same bytes as the reference');
    } else {
      assert.equal(signature[0], 255, 'leaves spent: stateless signature');
    }
  },
});

test(`${T} SHRINCS: stateful leaves byte-equal to the reference, forced stateless, then stateless fallback`, async () => {
  const sh = getScheme('shrincs');
  const h = testBytes('device-shrincs-run');
  let info = await dev.client.pqInfo('shrincs', SHRINCS_PATH);
  // forced stateless while leaves remain: no leaf spent
  if (info.next < info.capacity) {
    const { signature } = await dev.client.signHash('shrincs', SHRINCS_PATH, h, { opts: SIGN_OPTS.SHRINCS_STATELESS });
    assert.equal(signature.length, SHRINCS.SL_SIG_SIZE);
    assert.ok(sh.verify(pk, h, signature));
    assert.equal((await dev.client.pqInfo('shrincs', SHRINCS_PATH)).next, info.next);
  }
  while (info.next < info.capacity) {
    const { signature } = await dev.client.signHash('shrincs', SHRINCS_PATH, h);
    assert.equal(hex(signature), hex(host.state.key.signSf(info.next, h)), `leaf ${info.next}`);
    info = await dev.client.pqInfo('shrincs', SHRINCS_PATH);
  }
  assert.ok(info.flags & FLAGS.EXHAUSTED);
  const { signature } = await dev.client.signHash('shrincs', SHRINCS_PATH, h);
  assert.equal(signature[0], 255);
  assert.ok(sh.verify(pk, h, signature), 'stateless fallback');
});

test(`${T} SHRINCS: no slot -> 6A88; a stateless-only slot; slots full -> 6A84`, { skip: !SLOW && 'set HYBRIDSIGNER_SLOW=1 (3 keygens on the device)' }, async () => {
  const sh = getScheme('shrincs');
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x30, signData("m/44'/9005'/0'/0'/9'", testBytes('x'))), SW.NO_KEY);
  const p1 = "m/44'/9005'/0'/0'/1'";
  const pk1 = await dev.client.pqKeygen('shrincs', p1, { params: shrincsParams(0, 2, 0xffffffff) });
  const h = testBytes('stateless-only');
  const { signature } = await dev.client.signHash('shrincs', p1, h);
  assert.equal(signature[0], 255);
  assert.ok(sh.verify(pk1, h, signature));
  // start = 0, but "Stateless only" chosen on the device: a stateless-only slot
  const p2 = "m/44'/9005'/0'/0'/2'";
  const pk2 = await dev.client.pqKeygen('shrincs', p2, { params: shrincsParams(0, 2, 0), choice: 'stateless' });
  const s2 = (await dev.client.signHash('shrincs', p2, h)).signature;
  assert.equal(s2[0], 255, 'stateless signature from a stateless-only slot');
  assert.equal(s2.length, SHRINCS.SL_SIG_SIZE);
  assert.ok(sh.verify(pk2, h, s2));
  assert.equal(hex(pk2), hex(SHRINCS.keygen(sh.deriveSeed(SEED, p2), { shape: 0, depth: 2 }).publicKey), 'same key, only the state differs');
  // fill the 4 slots: the keygen after the last one answers 6A84 (before any review)
  let full = false;
  for (let i = 3; i < 7 && !full; i++) {
    try {
      await dev.client.pqKeygen('shrincs', `m/44'/9005'/0'/0'/${i}'`, { params: shrincsParams(0, 1) });
    } catch (e) {
      assert.equal(e.statusCode, SW.NO_SHRINCS_SLOT);
      full = true;
    }
  }
  assert.ok(full, 'more than 4 SHRINCS slots');
  assert.equal(hex(await dev.client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(0, 3) })), hex(pk), 'existing slots still usable');
});
