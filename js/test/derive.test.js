// Key derivation (as ecml-signer): BIP32 secp256k1 for ECDSA, SLIP-0010
// ed25519 with a per-scheme HMAC key for the post-quantum schemes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bip32Secp256k1, mnemonicToSeed, packPath, parsePath, shrincsSeedFromNode, slip10Ed25519 } from '../lib/derive.js';
import { fromHex, hex } from '../lib/bytes.js';
import { listSchemes } from '../lib/schemes.js';
import { PATH, ETH_PATH, SEED, SPECULOS_MNEMONIC } from './helpers.js';

const TV1 = fromHex('000102030405060708090a0b0c0d0e0f');

test('SLIP-0010 ed25519 test vector 1', () => {
  const cases = [
    ['m', '90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb', '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7'],
    ["m/0'", '8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69', '68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3'],
    ["m/0'/1'", 'a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14', 'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2'],
    ["m/0'/1'/2'/2'/1000000000'", '68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230', '8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793'],
  ];
  for (const [path, cc, key] of cases) {
    const n = slip10Ed25519(TV1, path);
    assert.equal(hex(n.chainCode), cc, path);
    assert.equal(hex(n.key), key, path);
  }
});

test('BIP32 secp256k1 test vector 1', () => {
  assert.equal(hex(bip32Secp256k1(TV1, 'm').publicKey), '0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2');
  const n = bip32Secp256k1(TV1, "m/0'");
  assert.equal(hex(n.chainCode), '47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141');
  assert.equal(hex(n.privateKey), 'edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea');
});

test('PQ derivation forces every component hardened; ECDSA does not', () => {
  const hardened = "m/44'/60'/0'/0'/0'";
  for (const label of ['ML-DSA-44 seed', 'Falcon-512 seed', 'HSS seed', 'SHRINCS seed']) {
    assert.deepEqual(slip10Ed25519(SEED, ETH_PATH, label), slip10Ed25519(SEED, hardened, label), label);
  }
  assert.notDeepEqual(bip32Secp256k1(SEED, ETH_PATH).privateKey, bip32Secp256k1(SEED, hardened).privateKey);
});

test('every PQ scheme has its own HMAC key: one path, independent seeds', () => {
  const pq = listSchemes({ role: 'pq' });
  assert.equal(pq.length, 7);
  const keys = pq.map((s) => s.derivation.hmacKey);
  assert.deepEqual(keys, ['ML-DSA-44 seed', 'ML-DSA-65 seed', 'ML-DSA-87 seed', 'Falcon-512 seed', 'Falcon-1024 seed', 'HSS seed', 'SHRINCS seed']);
  const seeds = pq.map((s) => hex(s.deriveSeed(SEED, PATH)));
  assert.equal(new Set(seeds).size, seeds.length);
  // and none is the plain ed25519 node nor the secp256k1 key
  assert.ok(!seeds.includes(hex(slip10Ed25519(SEED, PATH).key)));
  assert.ok(!seeds.some((s) => s.includes(hex(bip32Secp256k1(SEED, PATH).privateKey))));
});

test('derivation is deterministic and path-sensitive', () => {
  for (const s of listSchemes({ role: 'pq' })) {
    assert.deepEqual(s.deriveSeed(SEED, PATH), s.deriveSeed(SEED, PATH), s.id);
    assert.notDeepEqual(s.deriveSeed(SEED, PATH), s.deriveSeed(SEED, "m/44'/1'/0'/0'/1'"), s.id);
    assert.notDeepEqual(s.deriveSeed(SEED, PATH), s.deriveSeed(mnemonicToSeed(SPECULOS_MNEMONIC, 'passphrase'), PATH), s.id);
  }
});

test('SHRINCS seed matches ledger-shrincs (tools/speculos/test_shrincs.py device_seed48, slot 0)', () => {
  const seed48 = shrincsSeedFromNode(slip10Ed25519(SEED, "m/44'/9005'/0'/0'/0'", 'SHRINCS seed'));
  assert.equal(hex(seed48), 'b8ddfd0adaeb3bb94e54cb9fc85f3090c148cfb9177d2d93a89ca5462a550664c5ab9303933d74250e4c0ed763cd7ad2');
});

test('path parsing and APDU packing (ecml-signer layout)', () => {
  assert.deepEqual(parsePath("m/44'/60h/0'/0/7"), [0x8000002c, 0x8000003c, 0x80000000, 0, 7]);
  assert.equal(hex(packPath(PATH)), '05' + '8000002c' + '80000001' + '80000000' + '80000000' + '80000000');
  assert.equal(hex(packPath('m')), '00');
  for (const bad of ['', '44/0', "m/44''", 'm/-1', 'm/2147483648', "m/0'/x", "m/1/2/3/4/5/6/7/8/9/10/11"]) {
    assert.throws(() => parsePath(bad), bad);
  }
});

test('invalid mnemonics are refused', () => {
  assert.throws(() => mnemonicToSeed(Array(12).fill('yellow').join(' ').replace(/yellow$/, 'banana')));
  assert.throws(() => mnemonicToSeed('yellow yellow'));
});
