// Device tests, ML-DSA-44 / 65 / 87 (PQ 0x00 / 0x01 / 0x02): keys derived as the host does,
// then the common signing tests. Targets and options: test/device-setup.js.
import { test } from 'node:test';
import { ETH_PATH, PATH, SEED, T, assert, dev, getScheme, hex, signingTests } from './device-setup.js';

const IDS = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];
const pks = {};

test(`${T} ML-DSA keys: KEYGEN = host derivation (SLIP-0010, every component hardened)`, async () => {
  for (const id of IDS) {
    pks[id] = await dev.client.pqKeygen(id, PATH);
    assert.equal(hex(pks[id]), hex(getScheme(id).deriveKey(SEED, PATH).publicKey), id);
    // a non-hardened path is derived as its hardened twin
    assert.equal(hex(await dev.client.pqKeygen(id, ETH_PATH)), hex(getScheme(id).deriveKey(SEED, "m/44'/60'/0'/0'/0'").publicKey), `${id} eth path`);
  }
});

for (const id of IDS) signingTests(id, { pk: () => pks[id] });
