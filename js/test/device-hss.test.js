// Device tests, HSS (PQ 0x20): the deterministic test key (TEST_INS builds), signatures
// byte-equal to the host signer across the bottom-tree renewal, the replace review, exhaustion.
// Targets and options: test/device-setup.js.
import { test } from 'node:test';
import * as HSS from '../lib/signers/hss.js';
import { FLAGS, HSS_PARAMS, INS, KEY_STATE, SW } from '../lib/device/protocol.js';
import { ETH_PATH, MOCK, PATH, T, assert, dev, expectSw, hex, signData, signingTests, sw, testBytes } from './device-setup.js';

const HSS_TEST_SEED = testBytes('device-hss-test-key');
let pk;
let host; // the host twin of the device key (same test seed)

test(`${T} HSS key: deterministic test key = host, built in steps, one device key whatever the path`, async () => {
  const steps = [];
  pk = await dev.client.pqKeygen('hss', PATH, { params: Uint8Array.of(HSS_PARAMS.TEST, ...HSS_TEST_SEED), onStep: (s) => steps.push(s) });
  host = HSS.keygen(HSS_TEST_SEED);
  assert.equal(hex(pk), hex(host.publicKey), 'HSS test key = host');
  assert.ok(steps.length >= 1 && steps.at(-1).ready);
  assert.equal(hex(await dev.client.pqKeygen('hss', ETH_PATH)), hex(pk), 'one device key whatever the path');
});

signingTests('hss', {
  pk: () => pk,
  check: (signature, before, h) => {
    assert.equal(HSS.signatureIndex(signature), before.next);
    host.state.q = before.next;
    assert.equal(hex(signature), hex(HSS.sign(host.state, h)), 'HSS: same bytes as the host signer');
  },
});

test(`${T} HSS: 34 signatures across the bottom-tree renewal, byte-equal to the host, counter in order`, async () => {
  const h = testBytes('device-hss-run');
  const start = (await dev.client.pqInfo('hss', PATH)).next;
  const n = 34 - (start % 32) > 0 ? 34 - (start % 32) : 34; // reach past the next renewal
  for (let i = 0; i < n; i++) {
    const info = await dev.client.pqInfo('hss', PATH);
    if (info.keyState === KEY_STATE.BUILDING) assert.equal(info.next % 32, 0, 'renewal only at a tree boundary');
    const { signature } = await dev.client.signHash('hss', PATH, h);
    host.state.q = start + i;
    assert.equal(HSS.signatureIndex(signature), start + i);
    assert.equal(hex(signature), hex(HSS.sign(host.state, h)), `index ${start + i}`);
  }
  assert.equal((await dev.client.pqInfo('hss', PATH)).next, start + n);
});

test(`${T} HSS: sign while renewing -> 6986; replacing the key needs approval (rejected: key and counter kept)`, async () => {
  const info = await dev.client.pqInfo('hss', PATH);
  if (info.keyState === KEY_STATE.BUILDING) assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x20, signData(PATH, testBytes('x'))), SW.STATE);
  await expectSw(dev.client.pqKeygen('hss', PATH, { params: Uint8Array.of(HSS_PARAMS.REPLACE), approve: false }), SW.REJECTED);
  assert.equal(hex(await dev.client.pqKeygen('hss', PATH)), hex(pk));
  assert.equal((await dev.client.pqInfo('hss', PATH)).next, info.next);
});

test(`${T} HSS exhaustion: B00B after 1024 signatures`, { skip: !MOCK && 'about 1000 signatures; checked on the mock' }, async () => {
  for (let info = await dev.client.pqInfo('hss', PATH); info.next < 1024; info = await dev.client.pqInfo('hss', PATH)) {
    await dev.client.signHash('hss', PATH, testBytes('exhaust'));
  }
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x20, signData(PATH, testBytes('x'))), SW.EXHAUSTED);
  assert.ok((await dev.client.pqInfo('hss', PATH)).flags & FLAGS.EXHAUSTED);
});
