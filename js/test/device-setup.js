// Shared setup of the device test files (test/device-*.test.js, one per PQ family plus
// device-common), hybrid-signer/doc/APDU.md. Importing this file opens the device before the
// file's tests and closes it after. The same files run against
//   * the mock device (lib/device/mock.js), by default;
//   * Speculos running the HybridSigner TEST_INS ELF (Nano S+, seed "yellow" x 12):
//       HYBRIDSIGNER_SPECULOS=127.0.0.1:9999 HYBRIDSIGNER_SPECULOS_API=http://127.0.0.1:5000
//   * a real device with a TEST_INS build: HYBRIDSIGNER_HID=1 (approve / reject when asked).
// HYBRIDSIGNER_AUTO=1 (test builds only): the device answers its own reviews (SET_SETTING 01,
// approve / reject / "Stateless only" as the test needs), nothing to press, nothing drawn.
// Every signature is verified by the host verifiers under the key the device returns, and
// every key the host can recompute (all but Falcon) is compared with it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { getScheme, BUILTIN_SCHEMES } from '../lib/schemes.js';
import { HybridSignerClient } from '../lib/device/client.js';
import { MockHybridSigner } from '../lib/device/mock.js';
import { HidTransport, SpeculosButtons, SpeculosTransport } from '../lib/device/transport.js';
import { AUTO_REVIEW, INS, SW } from '../lib/device/protocol.js';
import { packPath } from '../lib/derive.js';
import { hex, testBytes } from '../lib/bytes.js';
import { ETH_PATH, PATH, SEED } from './helpers.js';

export { ETH_PATH, PATH, SEED };

export const TARGET = process.env.HYBRIDSIGNER_SPECULOS ? 'speculos' : process.env.HYBRIDSIGNER_HID ? 'hid' : 'mock';
export const MOCK = TARGET === 'mock';
export const AUTO = process.env.HYBRIDSIGNER_AUTO === '1';
export const SLOW = MOCK || process.env.HYBRIDSIGNER_SLOW === '1';
export const PQ = BUILTIN_SCHEMES.filter((id) => id !== 'ecdsa-secp256k1');
export const STATELESS = PQ.filter((id) => !getScheme(id).stateful);
export const SHRINCS_PATH = "m/44'/9005'/0'/0'/0'";
export const pathOf = (id) => (id === 'shrincs' ? SHRINCS_PATH : PATH);
/** Test name prefix: the target, and "auto" when the device answers its own reviews. */
export const T = `[${TARGET}${AUTO ? ' auto' : ''}]`;

/** dev.client is set once the device is open (before the first test of the file). */
export const dev = { client: null };

before(async () => {
  if (MOCK) {
    const mock = new MockHybridSigner({ seed: SEED });
    dev.client = new HybridSignerClient(mock, {
      reviewer: AUTO ? null : (approve, o) => mock.resolveReview(approve, o), autoReview: AUTO, errorMs: 0, keygenMs: 0,
    });
  } else if (TARGET === 'speculos') {
    const t = await SpeculosTransport.open(process.env.HYBRIDSIGNER_SPECULOS);
    const buttons = new SpeculosButtons(process.env.HYBRIDSIGNER_SPECULOS_API ?? 'http://127.0.0.1:5000');
    dev.client = new HybridSignerClient(t, { reviewer: AUTO ? null : (approve, o) => buttons.resolve(approve, o), autoReview: AUTO });
  } else {
    dev.client = new HybridSignerClient(await HidTransport.open(), {
      reviewer: AUTO ? null : async (approve) => console.error(`>>> ${approve ? 'APPROVE' : 'REJECT'} on the device`),
      autoReview: AUTO,
    });
  }
  assert.ok(await dev.client.isHybridSigner(), 'the HybridSigner app is not running');
  // every device file signs hashes: a test build with Blind signing on
  await dev.client.setBlindSigning(true);
});

after(async () => {
  if (!dev.client) return;
  if (AUTO) await dev.client.setAutoReview(AUTO_REVIEW.OFF).catch(() => {});
  await dev.client.t.close();
});

export const expectSw = async (promise, sw, what) => {
  await assert.rejects(promise, (e) => {
    assert.equal(e.statusCode, sw, `${what ?? ''}: SW 0x${e.statusCode?.toString(16)} instead of 0x${sw.toString(16)}`);
    return true;
  });
};
/** Status word of a raw APDU. */
export const sw = async (ins, p1, p2, data) => (await dev.client.raw(ins, p1, p2, data)).sw;
/** path || hash || [opts]: the data of the *_SIGN_HASH instructions. */
export const signData = (path, hash, opts) => Uint8Array.from([...packPath(path), ...hash, ...(opts === undefined ? [] : [opts])]);

/**
 * The three signing tests every PQ signer passes: an approved signature verifies under the
 * device key (and only under it), hybrid ECDSA + PQ over one hash in one review, and a rejected
 * review spends nothing. pk(): the device public key (from the file's keygen test); check(sig,
 * before, h): the signer's extra checks on an approved signature (byte-equality with the host
 * for the stateful ones); path: where the key lives.
 */
export function signingTests(id, { pk, check = null, path = pathOf(id) } = {}) {
  const s = getScheme(id);
  const client = () => dev.client;

  test(`${T} ${id}: approved signature verifies under the device key`, async () => {
    const h = testBytes(`device-${id}`);
    const before = s.stateful ? await client().pqInfo(id, path) : null;
    const { signature, classical } = await client().signHash(id, path, h);
    assert.equal(classical, null);
    assert.ok(s.verify(pk(), h, signature), 'signature does not verify');
    assert.ok(!s.verify(pk(), testBytes('other'), signature));
    if (check) await check(signature, before, h);
    if (s.stateful) assert.equal((await client().pqInfo(id, path)).next, before.next + 1, 'one signature, one index');
  });

  test(`${T} ${id}: hybrid ECDSA + ${id}, one review, both halves verify`, async () => {
    const h = testBytes(`device-hybrid-${id}`);
    // Falcon caches one key per variant: stay on its path (see the Falcon cache test)
    const hybridPath = id === 'shrincs' ? SHRINCS_PATH : id.startsWith('falcon') ? PATH : ETH_PATH;
    const params = id === 'shrincs' ? shrincsParams(0, 3) : undefined;
    const pqPk = id === 'hss' ? pk() : await client().pqKeygen(id, hybridPath, { params });
    const r = await client().signHybrid('ecdsa-secp256k1', id, hybridPath, h);
    const ecdsaPk = (await client().getEcdsaPublicKey(hybridPath)).publicKey;
    assert.ok(getScheme('ecdsa-secp256k1').verify(ecdsaPk, h, r.classical.der), 'ECDSA half');
    assert.ok(r.classical.v === 0 || r.classical.v === 1);
    assert.ok(s.verify(pqPk, h, r.signature), 'PQ half');
  });

  test(`${T} ${id}: rejected review -> 6985, then RUN -> 6986, nothing spent`, async () => {
    const before = await client().pqInfo(id, path);
    await expectSw(client().signHash(id, path, testBytes('rejected'), { approve: false }), SW.REJECTED);
    assert.equal(await sw(INS.RUN), SW.STATE);
    assert.deepEqual(await client().pqInfo(id, path), before);
  });
}

/** SHRINCS KEYGEN params: shape || depth || start (BE u32). */
export const shrincsParams = (shape, depth, start = 0) => Uint8Array.from([shape, depth, (start >>> 24) & 0xff, (start >>> 16) & 0xff, (start >>> 8) & 0xff, start & 0xff]);

export { assert, getScheme, hex, testBytes };
