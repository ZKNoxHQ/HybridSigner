// Turns the output of tools/hss_core_host (the device's hss_core.c on the host) into
// test/fixtures/hss_device_core.json. See test/hss.test.js.
//   cc -O2 -Itools/host-shim -I<ledger-hss/src> -I<ledger-shrincs/src/shrincs> tools/hss_core_host.c \
//      <ledger-hss/src/hss_core.c> <ledger-shrincs/src/shrincs/sh_sha256.c> -o hss_core_host
//   ./hss_core_host <seed> <msg> 0 1 31 32 33 1023 > out.txt
//   node tools/gen-hss-fixture.mjs <seed> <msg> "0 1 31 32 33 1023" out.txt
import { readFileSync, writeFileSync } from 'node:fs';
const [seed, msg, qs, file] = process.argv.slice(2);
const lines = readFileSync(file, 'utf8').trim().split('\n');
const q = qs.split(' ').map(Number);
writeFileSync(new URL('../test/fixtures/hss_device_core.json', import.meta.url), JSON.stringify({
  source: 'ledger-hss/src/hss_core.c compiled on the host (tools/hss_core_host.c), test key rnd = SHA-256(seed || u8(label) || u16(index))',
  seed, msg, publicKey: lines[0],
  signatures: q.map((qq, i) => ({ q: qq, sig: lines[1 + i] })),
}, null, 1));
