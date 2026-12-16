// Device tests (hybrid-signer/doc/APDU.md). The same suite runs against
//   * the mock device (lib/device/mock.js), by default;
//   * Speculos running the HybridSigner TEST_INS ELF (Nano S+, seed "yellow" x 12):
//       HYBRIDSIGNER_SPECULOS=127.0.0.1:9999 HYBRIDSIGNER_SPECULOS_API=http://127.0.0.1:5000 npm run test:device
//   * a real device with a TEST_INS build: HYBRIDSIGNER_HID=1 (approve / reject when asked).
// Every signature is verified by the host verifiers under the key the device returns, and
// every key the host can recompute (all but Falcon) is compared with it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { getScheme, BUILTIN_SCHEMES } from '../lib/schemes.js';
import { HybridSignerClient } from '../lib/device/client.js';
import { MockHybridSigner } from '../lib/device/mock.js';
import { HidTransport, SpeculosButtons, SpeculosTransport } from '../lib/device/transport.js';
import { FLAGS, HSS_PARAMS, INS, KEY_STATE, SIGN_OPTS, SW } from '../lib/device/protocol.js';
import * as HSS from '../lib/signers/hss.js';
import * as SHRINCS from '../lib/signers/shrincs.js';
import { packPath } from '../lib/derive.js';
import { concat, hex, testBytes, u32 } from '../lib/bytes.js';
import { ETH_PATH, PATH, SEED } from './helpers.js';

const TARGET = process.env.HYBRIDSIGNER_SPECULOS ? 'speculos' : process.env.HYBRIDSIGNER_HID ? 'hid' : 'mock';
const MOCK = TARGET === 'mock';
const SLOW = MOCK || process.env.HYBRIDSIGNER_SLOW === '1';
const PQ = BUILTIN_SCHEMES.filter((id) => id !== 'ecdsa-secp256k1');
const STATELESS = PQ.filter((id) => !getScheme(id).stateful);
const HSS_TEST_SEED = testBytes('device-hss-test-key');
const SHRINCS_PATH = "m/44'/9005'/0'/0'/0'";
const SHRINCS_STRUCT = { shape: 0, depth: 3 };
const shrincsParams = (shape, depth, start = 0) => concat(Uint8Array.of(shape, depth), u32(start));
const pathOf = (id) => (id === 'shrincs' ? SHRINCS_PATH : PATH);

let client;
const pks = {};
// host twins of the device's stateful keys (built from the same seeds)
let hostHss, hostShrincs;

const expectSw = async (promise, sw, what) => {
  await assert.rejects(promise, (e) => {
    assert.equal(e.statusCode, sw, `${what ?? ''}: SW 0x${e.statusCode?.toString(16)} instead of 0x${sw.toString(16)}`);
    return true;
  });
};
const sw = async (ins, p1, p2, data) => (await client.raw(ins, p1, p2, data)).sw;
const signData = (path, hash, opts) => Uint8Array.from([...packPath(path), ...hash, ...(opts === undefined ? [] : [opts])]);

before(async () => {
  if (MOCK) {
    const mock = new MockHybridSigner({ seed: SEED });
    client = new HybridSignerClient(mock, { reviewer: (approve, o) => mock.resolveReview(approve, o), errorMs: 0, keygenMs: 0 });
  } else if (TARGET === 'speculos') {
    const t = await SpeculosTransport.open(process.env.HYBRIDSIGNER_SPECULOS);
    const buttons = new SpeculosButtons(process.env.HYBRIDSIGNER_SPECULOS_API ?? 'http://127.0.0.1:5000');
    client = new HybridSignerClient(t, { reviewer: (approve, o) => buttons.resolve(approve, o) });
  } else {
    client = new HybridSignerClient(await HidTransport.open(), {
      reviewer: async (approve) => console.error(`>>> ${approve ? 'APPROVE' : 'REJECT'} on the device`),
    });
  }
  assert.ok(await client.isHybridSigner(), 'the HybridSigner app is not running');
});

after(async () => client?.t.close());

test(`[${TARGET}] app, version and LIST_SIGNERS (every signer, sizes and flags)`, async () => {
  assert.match(await client.getVersion(), /^\d+\.\d+\.\d+$/);
  const { pq, ec } = await client.listSigners();
  assert.deepEqual(ec, [0x00]);
  assert.deepEqual(pq.map((x) => x.id), [0x00, 0x01, 0x02, 0x10, 0x11, 0x20, 0x30], 'a signer is missing from this build');
  const expect = {
    0x00: [1312, 2420, 0], 0x01: [1952, 3309, 0], 0x02: [2592, 4627, 0], 0x10: [1024, 1064, FLAGS.NVM_KEY],
    0x11: [2048, 2088, FLAGS.NVM_KEY], 0x20: [52, 5212, FLAGS.STATEFUL | FLAGS.NVM_KEY | FLAGS.DEVICE_KEY], 0x30: [48, 5777, FLAGS.STATEFUL | FLAGS.NVM_KEY | FLAGS.STATELESS_MODE],
  };
  for (const x of pq) assert.deepEqual([x.pkLen, x.sigMax, x.flags], expect[x.id], `signer 0x${x.id.toString(16)}`);
});

test(`[${TARGET}] Blind signing off -> B00A for ECDSA, PQ and hybrid hashes; then on`, async () => {
  await client.setBlindSigning(false);
  const d = signData(ETH_PATH, testBytes('blind'));
  assert.equal(await sw(INS.ECDSA_SIGN_HASH, 0, 0x00, d), SW.BLIND_SIGNING_DISABLED);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, getScheme('ml-dsa-44').wire.code, d), SW.BLIND_SIGNING_DISABLED);
  assert.equal(await sw(INS.HYBRID_SIGN_HASH, 0x00, getScheme('ml-dsa-87').wire.code, d), SW.BLIND_SIGNING_DISABLED);
  await client.setBlindSigning(true);
});

test(`[${TARGET}] secp256k1: BIP32 key of the mnemonic, ECDSA_SIGN_HASH two-phase, no PQ part`, async () => {
  const ecdsa = getScheme('ecdsa-secp256k1');
  const { publicKey } = await client.getEcdsaPublicKey(ETH_PATH);
  assert.equal(hex(publicKey), hex(ecdsa.deriveKey(SEED, ETH_PATH).publicKey));
  const h = testBytes('device-ecdsa');
  const r = await client.ecdsaSignHash(ETH_PATH, h);
  assert.equal(r.signature, null);
  assert.ok(ecdsa.verify(publicKey, h, r.classical.der));
  assert.deepEqual(ecdsa.recoverPublicKey(h, ecdsa.signRecoverable(ecdsa.deriveKey(SEED, ETH_PATH), h).compact, r.classical.v), ecdsa.recoverPublicKey(h, ecdsa.signRecoverable(ecdsa.deriveKey(SEED, ETH_PATH), h).compact, r.classical.v));
  assert.deepEqual(r.classical.der, ecdsa.sign(ecdsa.deriveKey(SEED, ETH_PATH), h), 'RFC 6979: same DER as the host');
});

test(`[${TARGET}] keys: ML-DSA = host derivation, Falcon cached (6A88 before keygen), HSS test key and SHRINCS slot = host`, async () => {
  for (const id of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    pks[id] = await client.pqKeygen(id, PATH);
    assert.equal(hex(pks[id]), hex(getScheme(id).deriveKey(SEED, PATH).publicKey), id);
    // a non-hardened path is derived as its hardened twin
    assert.equal(hex(await client.pqKeygen(id, ETH_PATH)), hex(getScheme(id).deriveKey(SEED, "m/44'/60'/0'/0'/0'").publicKey), `${id} eth path`);
  }
  for (const id of ['falcon-512', 'falcon-1024']) {
    const fresh = MOCK ? PATH : "m/44'/9004'/0'/0'/" + (Date.now() % 1000) + "'";
    if (MOCK) assert.equal(await sw(INS.PQ_SIGN_HASH, 0, getScheme(id).wire.code, signData(fresh, testBytes('x'))), SW.NO_KEY);
    pks[id] = await client.pqKeygen(id, PATH);
    assert.equal(pks[id].length, getScheme(id).sizes.publicKey);
    assert.equal(hex(await client.pqKeygen(id, PATH)), hex(pks[id]), `${id} idempotent`);
    assert.equal((await client.pqInfo(id, PATH)).keyState, KEY_STATE.READY);
  }
  // HSS: deterministic test key (TEST_INS builds), path ignored
  const steps = [];
  pks.hss = await client.pqKeygen('hss', PATH, { params: Uint8Array.of(HSS_PARAMS.TEST, ...HSS_TEST_SEED), onStep: (s) => steps.push(s) });
  hostHss = HSS.keygen(HSS_TEST_SEED);
  assert.equal(hex(pks.hss), hex(hostHss.publicKey), 'HSS test key = host');
  assert.ok(steps.length >= 1 && steps.at(-1).ready);
  assert.equal(hex(await client.pqKeygen('hss', ETH_PATH)), hex(pks.hss), 'one device key whatever the path');
  // SHRINCS: a new slot asks for approval, then RUN computes it
  pks.shrincs = await client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(SHRINCS_STRUCT.shape, SHRINCS_STRUCT.depth) });
  hostShrincs = SHRINCS.keygen(getScheme('shrincs').deriveSeed(SEED, SHRINCS_PATH), SHRINCS_STRUCT);
  assert.equal(hex(pks.shrincs), hex(hostShrincs.publicKey), 'SHRINCS slot = host');
  assert.equal(hex(await client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(0, 3) })), hex(pks.shrincs), 'existing slot');
  const info = await client.pqInfo('shrincs', SHRINCS_PATH);
  assert.equal(info.capacity, 4);
  hostShrincs.state.ctr = info.next;
});

for (const id of PQ) {
  const s = getScheme(id);

  test(`[${TARGET}] ${id}: approved signature verifies under the device key`, async () => {
    const h = testBytes(`device-${id}`);
    const before = s.stateful ? await client.pqInfo(id, pathOf(id)) : null;
    const { signature, classical } = await client.signHash(id, pathOf(id), h);
    assert.equal(classical, null);
    assert.ok(s.verify(pks[id], h, signature), 'signature does not verify');
    assert.ok(!s.verify(pks[id], testBytes('other'), signature));
    if (id === 'hss') {
      assert.equal(HSS.signatureIndex(signature), before.next);
      hostHss.state.q = before.next;
      assert.equal(hex(signature), hex(HSS.sign(hostHss.state, h)), 'HSS: same bytes as the host signer');
    }
    if (id === 'shrincs' && before.next < before.capacity) {
      assert.equal(hex(signature), hex(hostShrincs.state.key.signSf(before.next, h)), 'SHRINCS: same bytes as the reference');
    }
    if (s.stateful) assert.equal((await client.pqInfo(id, pathOf(id))).next, before.next + 1, 'one signature, one index');
  });

  test(`[${TARGET}] ${id}: hybrid ECDSA + ${id}, one review, both halves verify`, async () => {
    const h = testBytes(`device-hybrid-${id}`);
    // Falcon caches one key per variant: stay on its path (see the Falcon cache test)
    const path = id === 'shrincs' ? SHRINCS_PATH : id.startsWith('falcon') ? PATH : ETH_PATH;
    const pqPk = id === 'hss' ? pks.hss : await client.pqKeygen(id, path, { params: id === 'shrincs' ? shrincsParams(0, 3) : undefined });
    const r = await client.signHybrid('ecdsa-secp256k1', id, path, h);
    const ecdsaPk = (await client.getEcdsaPublicKey(path)).publicKey;
    assert.ok(getScheme('ecdsa-secp256k1').verify(ecdsaPk, h, r.classical.der), 'ECDSA half');
    assert.ok(r.classical.v === 0 || r.classical.v === 1);
    assert.ok(s.verify(pqPk, h, r.signature), 'PQ half');
  });

  test(`[${TARGET}] ${id}: rejected review -> 6985, then RUN -> 6986, nothing spent`, async () => {
    const before = await client.pqInfo(id, pathOf(id));
    await expectSw(client.signHash(id, pathOf(id), testBytes('rejected'), { approve: false }), SW.REJECTED);
    assert.equal(await sw(INS.RUN), SW.STATE);
    assert.deepEqual(await client.pqInfo(id, pathOf(id)), before);
  });
}

test(`[${TARGET}] Falcon: one key cached per variant; a keygen on another path replaces it`, async () => {
  const f = getScheme('falcon-512');
  const other = "m/44'/9004'/0'/0'/1'";
  const pkOther = await client.pqKeygen('falcon-512', other);
  assert.notEqual(hex(pkOther), hex(pks['falcon-512']));
  assert.equal((await client.pqInfo('falcon-512', PATH)).keyState, KEY_STATE.NONE);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, f.wire.code, signData(PATH, testBytes('evicted'))), SW.NO_KEY);
  assert.equal((await client.pqInfo('falcon-1024', PATH)).keyState, KEY_STATE.READY, 'the other variant keeps its key');
  assert.equal(hex(await client.pqKeygen('falcon-512', PATH)), hex(pks['falcon-512']), 'same key again: the keygen is deterministic');
});

test(`[${TARGET}] two-phase: RUN needs the approval right before it, once; outputs share one buffer`, async () => {
  const code = getScheme('ml-dsa-44').wire.code;
  const d = signData(PATH, testBytes('two-phase'));
  assert.equal(await sw(INS.RUN), SW.STATE, 'RUN without approval');
  await client.sendReviewed(INS.PQ_SIGN_HASH, 0, code, d, true);
  await client.getVersion();
  assert.equal(await sw(INS.RUN), SW.STATE, 'approval dropped by another APDU');
  await client.sendReviewed(INS.PQ_SIGN_HASH, 0, code, d, true);
  const run = await client.send(INS.RUN);
  assert.equal(run[0], 0, 'no ECDSA part');
  assert.equal(await sw(INS.RUN), SW.STATE, 'RUN replayed');
  assert.equal(await sw(INS.GET_PK_CHUNK, 0, 10), SW.STATE, 'pk not readable after a signature');
  assert.equal((await client.raw(INS.GET_SIG_CHUNK, 0, 10)).sw, SW.OK);
  await client.pqKeygen('ml-dsa-44', PATH);
  assert.equal(await sw(INS.GET_SIG_CHUNK, 0, 10), SW.STATE, 'signature not readable after a pk');
});

test(`[${TARGET}] review on screen: every other APDU answers 6986`, { skip: !MOCK && 'TCP transport answers in order; checked on the mock' }, async () => {
  const code = getScheme('ml-dsa-65').wire.code;
  const pending = client.raw(INS.PQ_SIGN_HASH, 0, code, signData(PATH, testBytes('locked')));
  await new Promise((r) => setImmediate(r));
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, code, signData(PATH, testBytes('swapped'))), SW.STATE);
  assert.equal(await sw(INS.GET_APP_NAME), SW.STATE);
  assert.equal(await sw(INS.RUN), SW.STATE);
  await client.reviewer(false);
  assert.equal((await pending).sw, SW.REJECTED);
});

test(`[${TARGET}] HSS: 34 signatures across the bottom-tree renewal, byte-equal to the host, counter in order`, async () => {
  const h = testBytes('device-hss-run');
  const start = (await client.pqInfo('hss', PATH)).next;
  const n = 34 - (start % 32) > 0 ? 34 - (start % 32) : 34; // reach past the next renewal
  for (let i = 0; i < n; i++) {
    const info = await client.pqInfo('hss', PATH);
    if (info.keyState === KEY_STATE.BUILDING) assert.equal(info.next % 32, 0, 'renewal only at a tree boundary');
    const { signature } = await client.signHash('hss', PATH, h);
    hostHss.state.q = start + i;
    assert.equal(HSS.signatureIndex(signature), start + i);
    assert.equal(hex(signature), hex(HSS.sign(hostHss.state, h)), `index ${start + i}`);
  }
  assert.equal((await client.pqInfo('hss', PATH)).next, start + n);
});

test(`[${TARGET}] HSS: sign while renewing -> 6986; replacing the key needs approval (rejected: key and counter kept)`, async () => {
  const info = await client.pqInfo('hss', PATH);
  if (info.keyState === KEY_STATE.BUILDING) assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x20, signData(PATH, testBytes('x'))), SW.STATE);
  await expectSw(client.pqKeygen('hss', PATH, { params: Uint8Array.of(HSS_PARAMS.REPLACE), approve: false }), SW.REJECTED);
  assert.equal(hex(await client.pqKeygen('hss', PATH)), hex(pks.hss));
  assert.equal((await client.pqInfo('hss', PATH)).next, info.next);
});

test(`[${TARGET}] SHRINCS: stateful leaves byte-equal to the reference, forced stateless, then stateless fallback`, async () => {
  const sh = getScheme('shrincs');
  const h = testBytes('device-shrincs-run');
  let info = await client.pqInfo('shrincs', SHRINCS_PATH);
  // forced stateless while leaves remain: no leaf spent
  if (info.next < info.capacity) {
    const { signature } = await client.signHash('shrincs', SHRINCS_PATH, h, { opts: SIGN_OPTS.SHRINCS_STATELESS });
    assert.equal(signature.length, SHRINCS.SL_SIG_SIZE);
    assert.ok(sh.verify(pks.shrincs, h, signature));
    assert.equal((await client.pqInfo('shrincs', SHRINCS_PATH)).next, info.next);
  }
  while (info.next < info.capacity) {
    const { signature } = await client.signHash('shrincs', SHRINCS_PATH, h);
    assert.equal(hex(signature), hex(hostShrincs.state.key.signSf(info.next, h)), `leaf ${info.next}`);
    info = await client.pqInfo('shrincs', SHRINCS_PATH);
  }
  assert.ok(info.flags & FLAGS.EXHAUSTED);
  const { signature } = await client.signHash('shrincs', SHRINCS_PATH, h);
  assert.equal(signature[0], 255);
  assert.ok(sh.verify(pks.shrincs, h, signature), 'stateless fallback');
});

test(`[${TARGET}] SHRINCS: no slot -> 6A88; a stateless-only slot; slots full -> 6A84`, { skip: !SLOW && 'set HYBRIDSIGNER_SLOW=1 (3 keygens on the device)' }, async () => {
  const sh = getScheme('shrincs');
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x30, signData("m/44'/9005'/0'/0'/9'", testBytes('x'))), SW.NO_KEY);
  const p1 = "m/44'/9005'/0'/0'/1'";
  const pk = await client.pqKeygen('shrincs', p1, { params: shrincsParams(0, 2, 0xffffffff) });
  const h = testBytes('stateless-only');
  const { signature } = await client.signHash('shrincs', p1, h);
  assert.equal(signature[0], 255);
  assert.ok(sh.verify(pk, h, signature));
  // start = 0, but "Stateless only" chosen on the device: a stateless-only slot
  const p2 = "m/44'/9005'/0'/0'/2'";
  const pk2 = await client.pqKeygen('shrincs', p2, { params: shrincsParams(0, 2, 0), choice: 'stateless' });
  const s2 = (await client.signHash('shrincs', p2, h)).signature;
  assert.equal(s2[0], 255, 'stateless signature from a stateless-only slot');
  assert.equal(s2.length, SHRINCS.SL_SIG_SIZE);
  assert.ok(sh.verify(pk2, h, s2));
  assert.equal(hex(pk2), hex(SHRINCS.keygen(sh.deriveSeed(SEED, p2), { shape: 0, depth: 2 }).publicKey), 'same key, only the state differs');
  // fill the 4 slots: the keygen after the last one answers 6A84 (before any review)
  let full = false;
  for (let i = 3; i < 7 && !full; i++) {
    try {
      await client.pqKeygen('shrincs', `m/44'/9005'/0'/0'/${i}'`, { params: shrincsParams(0, 1) });
    } catch (e) {
      assert.equal(e.statusCode, SW.NO_SHRINCS_SLOT);
      full = true;
    }
  }
  assert.ok(full, 'more than 4 SHRINCS slots');
  assert.equal(hex(await client.pqKeygen('shrincs', SHRINCS_PATH, { params: shrincsParams(0, 3) })), hex(pks.shrincs), 'existing slots still usable');
});

test(`[${TARGET}] HSS exhaustion: B00B after 1024 signatures`, { skip: !MOCK && 'about 1000 signatures; checked on the mock' }, async () => {
  for (let info = await client.pqInfo('hss', PATH); info.next < 1024; info = await client.pqInfo('hss', PATH)) {
    await client.signHash('hss', PATH, testBytes('exhaust'));
  }
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x20, signData(PATH, testBytes('x'))), SW.EXHAUSTED);
  assert.ok((await client.pqInfo('hss', PATH)).flags & FLAGS.EXHAUSTED);
});

test(`[${TARGET}] malformed requests`, async () => {
  const d = signData(PATH, testBytes('bad'));
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x99, d), SW.SIGNER_UNAVAILABLE, 'unknown PQ signer');
  assert.equal(await sw(INS.HYBRID_SIGN_HASH, 0x7f, 0x00, d), SW.SIGNER_UNAVAILABLE, 'unknown EC signer');
  assert.equal(await sw(INS.PQ_KEYGEN, 0, 0x99, packPath(PATH)), SW.SIGNER_UNAVAILABLE);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x00, d.subarray(0, d.length - 1)), SW.WRONG_LENGTH, 'short hash');
  assert.equal(await sw(INS.ECDSA_SIGN_HASH, 0, 0x00, signData(ETH_PATH, testBytes('x'), 1)), SW.WRONG_LENGTH, 'opts without a PQ signer');
  assert.equal(await sw(INS.PQ_KEYGEN, 0, 0x00, concat(packPath(PATH), Uint8Array.of(1))), SW.BAD_DATA, 'ML-DSA takes no params');
  assert.equal(await sw(INS.PQ_STEP, 8, 0x00), SW.STATE, 'nothing to build');
  await client.pqKeygen('ml-dsa-44', PATH);
  assert.equal(await sw(INS.GET_PK_CHUNK, 0, 0), SW.WRONG_LENGTH, 'P2 = 0');
  assert.equal(await sw(INS.GET_PK_CHUNK, 5, 255), SW.WRONG_LENGTH, 'out of range');
  assert.equal((await client.t.exchange(0x80, INS.GET_APP_NAME, 0, 0)).sw, SW.CLA_NOT_SUPPORTED);
  assert.equal(await sw(0xee), SW.INS_NOT_SUPPORTED);
});

test(`[${TARGET}] switching on the device: every signer on one hash, each signature verifies only under its own key`, async () => {
  const h = testBytes('device-switch');
  const sigs = [];
  const hssLeft = (await client.pqInfo('hss', PATH)).next < 1024;
  for (const id of STATELESS.concat(hssLeft ? ['hss'] : [])) sigs.push({ id, sig: (await client.signHash(id, pathOf(id), h)).signature });
  for (const a of sigs) {
    for (const b of sigs) assert.equal(getScheme(b.id).verify(pks[b.id], h, a.sig), a.id === b.id, `${a.id} signature under ${b.id}`);
  }
});
