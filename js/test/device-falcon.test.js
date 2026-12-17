// Device tests, Falcon-512 / 1024 (PQ 0x10 / 0x11): the device keygen is not reproduced on the
// host, so the keys come from the device (6A88 before a keygen, one cached key per variant).
// Targets and options: test/device-setup.js.
import { test } from 'node:test';
import { INS, KEY_STATE, SW } from '../lib/device/protocol.js';
import { MOCK, PATH, T, assert, dev, getScheme, hex, signData, signingTests, sw, testBytes } from './device-setup.js';

const IDS = ['falcon-512', 'falcon-1024'];
const pks = {};

test(`${T} Falcon keys: 6A88 before the keygen, keygen idempotent, key READY`, async () => {
  for (const id of IDS) {
    const fresh = MOCK ? PATH : "m/44'/9004'/0'/0'/" + (Date.now() % 1000) + "'";
    if (MOCK) assert.equal(await sw(INS.PQ_SIGN_HASH, 0, getScheme(id).wire.code, signData(fresh, testBytes('x'))), SW.NO_KEY);
    pks[id] = await dev.client.pqKeygen(id, PATH);
    assert.equal(pks[id].length, getScheme(id).sizes.publicKey);
    assert.equal(hex(await dev.client.pqKeygen(id, PATH)), hex(pks[id]), `${id} idempotent`);
    assert.equal((await dev.client.pqInfo(id, PATH)).keyState, KEY_STATE.READY);
  }
});

for (const id of IDS) signingTests(id, { pk: () => pks[id] });

test(`${T} Falcon: one key cached per variant; a keygen on another path replaces it`, async () => {
  const f = getScheme('falcon-512');
  const other = "m/44'/9004'/0'/0'/1'";
  const pkOther = await dev.client.pqKeygen('falcon-512', other);
  assert.notEqual(hex(pkOther), hex(pks['falcon-512']));
  assert.equal((await dev.client.pqInfo('falcon-512', PATH)).keyState, KEY_STATE.NONE);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, f.wire.code, signData(PATH, testBytes('evicted'))), SW.NO_KEY);
  assert.equal((await dev.client.pqInfo('falcon-1024', PATH)).keyState, KEY_STATE.READY, 'the other variant keeps its key');
  assert.equal(hex(await dev.client.pqKeygen('falcon-512', PATH)), hex(pks['falcon-512']), 'same key again: the keygen is deterministic');
});
