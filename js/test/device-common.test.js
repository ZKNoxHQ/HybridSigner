// Device tests common to every signer: app, version and LIST_SIGNERS; Blind signing; ECDSA
// secp256k1; the two-phase RUN and the shared output buffer; the review lock; malformed APDUs;
// switching signers on the device. Targets and options: test/device-setup.js.
import { test } from 'node:test';
import { FLAGS, INS, SW } from '../lib/device/protocol.js';
import { packPath } from '../lib/derive.js';
import { concat } from '../lib/bytes.js';
import {
  AUTO, ETH_PATH, MOCK, PATH, SEED, STATELESS, T, assert, dev, getScheme, hex, pathOf, shrincsParams, signData, sw, testBytes,
} from './device-setup.js';

test(`${T} app, version and LIST_SIGNERS (every signer, sizes and flags)`, async () => {
  assert.match(await dev.client.getVersion(), /^\d+\.\d+\.\d+$/);
  const { pq, ec } = await dev.client.listSigners();
  assert.deepEqual(ec, [0x00]);
  const stateful = FLAGS.STATEFUL | FLAGS.NVM_KEY;
  const expect = {
    0x00: [1312, 2420, 0], 0x01: [1952, 3309, 0], 0x02: [2592, 4627, 0], 0x10: [1024, 1064, FLAGS.NVM_KEY],
    0x11: [2048, 2088, FLAGS.NVM_KEY], 0x20: [52, 5212, stateful | FLAGS.DEVICE_KEY], 0x30: [48, 5777, stateful | FLAGS.STATELESS_MODE],
    0x31: [48, 5777, stateful | FLAGS.STATELESS_MODE], // ETHSHRINCS: SHRINCS with Keccak-256
  };
  const ids = pq.map((x) => x.id);
  const required = Object.keys(expect).map(Number).filter((id) => id !== 0x31 || ids.includes(0x31));
  assert.deepEqual(ids, required, 'a signer is missing from this build');
  for (const x of pq) assert.deepEqual([x.pkLen, x.sigMax, x.flags], expect[x.id], `signer 0x${x.id.toString(16)}`);
});

test(`${T} Blind signing off -> B00A for ECDSA, PQ and hybrid hashes; then on`, async () => {
  await dev.client.setBlindSigning(false);
  const d = signData(ETH_PATH, testBytes('blind'));
  assert.equal(await sw(INS.ECDSA_SIGN_HASH, 0, 0x00, d), SW.BLIND_SIGNING_DISABLED);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, getScheme('ml-dsa-44').wire.code, d), SW.BLIND_SIGNING_DISABLED);
  assert.equal(await sw(INS.HYBRID_SIGN_HASH, 0x00, getScheme('ml-dsa-87').wire.code, d), SW.BLIND_SIGNING_DISABLED);
  await dev.client.setBlindSigning(true);
});

test(`${T} secp256k1: BIP32 key of the mnemonic, ECDSA_SIGN_HASH two-phase, no PQ part`, async () => {
  const ecdsa = getScheme('ecdsa-secp256k1');
  const { publicKey } = await dev.client.getEcdsaPublicKey(ETH_PATH);
  assert.equal(hex(publicKey), hex(ecdsa.deriveKey(SEED, ETH_PATH).publicKey));
  const h = testBytes('device-ecdsa');
  const r = await dev.client.ecdsaSignHash(ETH_PATH, h);
  assert.equal(r.signature, null);
  assert.ok(ecdsa.verify(publicKey, h, r.classical.der));
  const hostSig = ecdsa.signRecoverable(ecdsa.deriveKey(SEED, ETH_PATH), h);
  assert.equal(r.classical.v, hostSig.v, 'recovery bit of the same deterministic signature');
  assert.deepEqual(r.classical.der, ecdsa.sign(ecdsa.deriveKey(SEED, ETH_PATH), h), 'RFC 6979: same DER as the host');
});

test(`${T} two-phase: RUN needs the approval right before it, once; outputs share one buffer`, async () => {
  const code = getScheme('ml-dsa-44').wire.code;
  const d = signData(PATH, testBytes('two-phase'));
  assert.equal(await sw(INS.RUN), SW.STATE, 'RUN without approval');
  await dev.client.sendReviewed(INS.PQ_SIGN_HASH, 0, code, d, true);
  await dev.client.getVersion();
  assert.equal(await sw(INS.RUN), SW.STATE, 'approval dropped by another APDU');
  await dev.client.sendReviewed(INS.PQ_SIGN_HASH, 0, code, d, true);
  const run = await dev.client.send(INS.RUN);
  assert.equal(run[0], 0, 'no ECDSA part');
  assert.equal(await sw(INS.RUN), SW.STATE, 'RUN replayed');
  assert.equal(await sw(INS.GET_PK_CHUNK, 0, 10), SW.STATE, 'pk not readable after a signature');
  assert.equal((await dev.client.raw(INS.GET_SIG_CHUNK, 0, 10)).sw, SW.OK);
  await dev.client.pqKeygen('ml-dsa-44', PATH);
  assert.equal(await sw(INS.GET_SIG_CHUNK, 0, 10), SW.STATE, 'signature not readable after a pk');
});

test(`${T} review on screen: every other APDU answers 6986`, { skip: (!MOCK && 'TCP transport answers in order; checked on the mock') || (AUTO && 'no review on screen in auto mode') }, async () => {
  const code = getScheme('ml-dsa-65').wire.code;
  const pending = dev.client.raw(INS.PQ_SIGN_HASH, 0, code, signData(PATH, testBytes('locked')));
  await new Promise((r) => setImmediate(r));
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, code, signData(PATH, testBytes('swapped'))), SW.STATE);
  assert.equal(await sw(INS.GET_APP_NAME), SW.STATE);
  assert.equal(await sw(INS.RUN), SW.STATE);
  await dev.client.reviewer(false);
  assert.equal((await pending).sw, SW.REJECTED);
});

test(`${T} malformed requests`, async () => {
  const d = signData(PATH, testBytes('bad'));
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x99, d), SW.SIGNER_UNAVAILABLE, 'unknown PQ signer');
  assert.equal(await sw(INS.HYBRID_SIGN_HASH, 0x7f, 0x00, d), SW.SIGNER_UNAVAILABLE, 'unknown EC signer');
  assert.equal(await sw(INS.PQ_KEYGEN, 0, 0x99, packPath(PATH)), SW.SIGNER_UNAVAILABLE);
  assert.equal(await sw(INS.PQ_SIGN_HASH, 0, 0x00, d.subarray(0, d.length - 1)), SW.WRONG_LENGTH, 'short hash');
  assert.equal(await sw(INS.ECDSA_SIGN_HASH, 0, 0x00, signData(ETH_PATH, testBytes('x'), 1)), SW.WRONG_LENGTH, 'opts without a PQ signer');
  assert.equal(await sw(INS.PQ_KEYGEN, 0, 0x00, concat(packPath(PATH), Uint8Array.of(1))), SW.BAD_DATA, 'ML-DSA takes no params');
  assert.equal(await sw(INS.PQ_STEP, 8, 0x00), SW.STATE, 'nothing to build');
  await dev.client.pqKeygen('ml-dsa-44', PATH);
  assert.equal(await sw(INS.GET_PK_CHUNK, 0, 0), SW.WRONG_LENGTH, 'P2 = 0');
  assert.equal(await sw(INS.GET_PK_CHUNK, 5, 255), SW.WRONG_LENGTH, 'out of range');
  assert.equal((await dev.client.t.exchange(0x80, INS.GET_APP_NAME, 0, 0)).sw, SW.CLA_NOT_SUPPORTED);
  assert.equal(await sw(0xee), SW.INS_NOT_SUPPORTED);
  assert.equal(await sw(INS.SET_SETTING, 0x02, 0), SW.WRONG_P1P2, 'unknown setting');
  assert.equal(await sw(INS.SET_SETTING, 0x01, 4), SW.WRONG_P1P2, 'auto review value out of range');
});

test(`${T} switching on the device: every signer on one hash, each signature verifies only under its own key`, async () => {
  const h = testBytes('device-switch');
  // the device keys, whatever the other files did before: HSS keeps (or creates) its device
  // key, a SHRINCS slot is reused or created
  const pks = {};
  for (const id of STATELESS) pks[id] = await dev.client.pqKeygen(id, pathOf(id), { params: id === 'shrincs' ? shrincsParams(0, 3) : undefined });
  const hssLeft = (await dev.client.pqInfo('hss', PATH)).next < 1024;
  if (hssLeft) pks.hss = await dev.client.pqKeygen('hss', PATH);
  const sigs = [];
  for (const id of Object.keys(pks)) sigs.push({ id, sig: (await dev.client.signHash(id, pathOf(id), h)).signature });
  for (const a of sigs) {
    for (const b of sigs) assert.equal(getScheme(b.id).verify(pks[b.id], h, a.sig), a.id === b.id, `${a.id} signature under ${b.id}`);
  }
  assert.ok(sigs.length >= STATELESS.length);
});
