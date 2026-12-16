// verify.js, the off-chain verification CLI, on a hybrid bundle of every scheme.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HybridSigner } from '../lib/hybrid-signer.js';
import { BUILTIN_SCHEMES } from '../lib/schemes.js';
import { flip, hex, testBytes } from '../lib/bytes.js';
import { PATH, SEED } from './helpers.js';

const cli = new URL('../verify.js', import.meta.url).pathname;
const run = (...a) => spawnSync(process.execPath, [cli, ...a], { encoding: 'utf8' });

test('verify.js: VALID (exit 0) and INVALID (exit 2) for every scheme, hybrid bundles', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hybridsigner-'));
  const signer = new HybridSigner({ seed: SEED });
  const hash = testBytes('cli');
  for (const id of BUILTIN_SCHEMES.filter((x) => x !== 'ecdsa-secp256k1')) {
    const b = signer.use(id).signHybrid(PATH, hash);
    const bundle = {
      scheme: id, publicKey: hex(b.pq.publicKey), signature: hex(b.pq.signature), hash: hex(hash),
      classical: { scheme: b.classical.scheme, publicKey: hex(b.classical.publicKey), der: hex(b.classical.der) },
    };
    const f = join(dir, `${id}.json`);
    writeFileSync(f, JSON.stringify(bundle));
    const ok = run(f);
    assert.equal(ok.status, 0, `${id}: ${ok.stdout}${ok.stderr}`);
    assert.match(ok.stdout, /VALID/);
    const bad = join(dir, `${id}-bad.json`);
    writeFileSync(bad, JSON.stringify({ ...bundle, signature: hex(flip(b.pq.signature, 100)) }));
    assert.equal(run(bad).status, 2, id);
    const badc = join(dir, `${id}-badc.json`);
    writeFileSync(badc, JSON.stringify({ ...bundle, classical: { ...bundle.classical, der: hex(flip(b.classical.der, 10)) } }));
    assert.equal(run(badc).status, 2, `${id} classical half`);
  }
  assert.equal(run().status, 1);
  assert.equal(run('--scheme', 'ml-dsa-44', '--pk', '00', '--sig', '00', '--message', 'x').status, 2);
});
