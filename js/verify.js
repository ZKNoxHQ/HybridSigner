#!/usr/bin/env node
// Off-chain verification of a HybridSigner signature, any scheme (as
// ecml-signer js/verify.js, for every signer).
//
//   node verify.js bundle.json
//   node verify.js --scheme falcon-512 --pk <hex> --sig <hex> --hash <hex>
//   node verify.js --scheme hss --pk <hex> --sig <hex> --message "text"   (keccak256 of the text)
//
// bundle.json: { "scheme", "publicKey", "signature", "hash" } (hex), optionally with
// "classical": { "scheme", "publicKey", "der" } for a hybrid signature (both halves must hold).
// Exit status 0 = VALID, 2 = INVALID, 1 = usage error.
import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { getScheme, listSchemes } from './lib/schemes.js';
import { fromHex } from './lib/bytes.js';

function args(argv) {
  const out = {};
  const pos = [];
  for (let i = 2; i < argv.length; i++) {
    if (!argv[i].startsWith('--')) { pos.push(argv[i]); continue; }
    out[argv[i].slice(2)] = argv[++i];
  }
  if (pos[0]) Object.assign(out, JSON.parse(readFileSync(pos[0], 'utf8')));
  return out;
}

function main() {
  const a = args(process.argv);
  if (!a.scheme) {
    console.error(`usage: node verify.js bundle.json | --scheme <${listSchemes().map((s) => s.id).join('|')}> --pk <hex> --sig <hex> (--hash <hex> | --message <text>)`);
    process.exit(1);
  }
  const hash = a.hash ? fromHex(a.hash) : keccak_256(new TextEncoder().encode(a.message ?? ''));
  const s = getScheme(a.scheme);
  let ok = s.verify(fromHex(a.publicKey ?? a.pk), hash, fromHex(a.signature ?? a.sig));
  console.log(`${s.name}: ${ok ? 'VALID' : 'INVALID'}`);
  if (a.classical) {
    const c = getScheme(a.classical.scheme);
    const okc = c.verify(fromHex(a.classical.publicKey), hash, fromHex(a.classical.der));
    console.log(`${c.name}: ${okc ? 'VALID' : 'INVALID'}`);
    ok = ok && okc;
  }
  process.exit(ok ? 0 : 2);
}

main();
