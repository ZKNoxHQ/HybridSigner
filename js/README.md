# HybridSigner JS kit and test suite

Host side of HybridSigner (the Ledger app that signs with ECDSA secp256k1 and a post-quantum scheme), in the style of
ecml-signer `js/`: ESM, `@noble/*`, Node 20+. One registry drives everything, so switching signers is one id.

| id | scheme | wire (CLA E0) | public key | signature | state |
|---|---|---|---|---|---|
| `ecdsa-secp256k1` | ECDSA secp256k1 (classical) | P1 = 0x00 | 65 | DER ≤ 72 + v | – |
| `ml-dsa-44` / `65` / `87` | ML-DSA (FIPS 204) | P2 = 0x00 / 0x01 / 0x02 | 1312 / 1952 / 2592 | 2420 / 3309 / 4627 | – |
| `falcon-512` / `1024` | Falcon (Round 3 spec) | P2 = 0x10 / 0x11 | 1024 / 2048 (raw h) | 1064 / 2088 (nonce ‖ raw s2) | – |
| `hss` | HSS, 2 × LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2 | P2 = 0x20 | 52 | 5212 | 1024 signatures |
| `shrincs` | SHRINCS (draft BIP-363, shrincs-bip v0.2.0) | P2 = 0x30 | 48 | 548 + 16/level, or 5777 stateless | depth + 1 (unbalanced) |

Wire codes, INS, layouts and status words follow `../doc/APDU.md`; every byte layout the device tests use
is in `lib/device/protocol.js`.

## Key derivation (as ecml-signer)

- ECDSA: BIP32 secp256k1 on the path as given.
- ML-DSA, Falcon, SHRINCS: SLIP-0010 ed25519 mode, every component forced hardened, master HMAC key `"<scheme> seed"`
  (`ML-DSA-44 seed`, `ML-DSA-65 seed`, `ML-DSA-87 seed`, `Falcon-512 seed`, `Falcon-1024 seed`, `SHRINCS seed`), then:
  ML-DSA `KeyGen_internal(k)`; Falcon device keygen on `k`; SHRINCS
  `SHA256("ZKNOX-SHRINCS"‖0‖k‖c) ‖ SHA256("ZKNOX-SHRINCS"‖1‖k‖c)[0:16]`.
- HSS on the device: one random TRNG key per device (not recoverable from the mnemonic; the path is ignored). Test
  builds accept `KEYGEN params 01 ‖ seed32`, a deterministic key with `rnd(label, index) = SHA-256(seed ‖ u8 label ‖
  u16 index)`, which the host reproduces byte for byte. The host signer (`HybridSigner`) also offers a SLIP-0010
  `"HSS seed"` key for software use.

## Use

```js
import { HybridSigner, verifyBundle } from './index.js';
const signer = new HybridSigner({ mnemonic, scheme: 'ml-dsa-65' });
const b = signer.signHybrid("m/44'/60'/0'/0/0", hash32);   // ECDSA + ML-DSA-65, same hash
signer.use('falcon-512').sign(path, hash32);                // switch signer
verifyBundle(hash32, b);                                    // both halves must hold
```

`node verify.js bundle.json` verifies any scheme off-chain (exit 0 VALID, 2 INVALID).

## Tests

```sh
npm install
npm test                 # 100 tests (device tests on the mock), ~16 s (npm run test:fast skips the slow loops)
HSS_PYTHON=<python with pyhsslms> SHRINCS_HOST=<ledger-shrincs tools/host/shrincs_host> npm test   # + 2 external checks
```

| file | what it checks |
|---|---|
| `derive.test.js` | SLIP-0010 and BIP32 test vectors, forced hardening, one HMAC key per scheme, SHRINCS seed = ledger-shrincs `test_shrincs.py`, path packing |
| `ecdsa.test.js` | RFC 6979, low-S (high-S twin refused), recovery bit, rejections |
| `mldsa.test.js` | NIST ACVP keyGen vectors for 44/65/87, sign/verify hedged and deterministic, bit flips, level independence |
| `falcon.test.js` | PQClean Falcon-1024 KATs, our verifier vs noble's on 512/1024, raw ↔ standard encodings, norm bound, strict decoding |
| `hss.test.js` | byte-identical to the device core (`hss_core.c` compiled on the host, q = 0, 1, 31, 32, 33, 1023), pyhsslms, index never reused, exhaustion at 1024, a failed signature still burns its index, every field tampered, splicing |
| `shrincs.test.js` | byte-identical to shrincs-bip @ 0870b89 (both shapes, context, stateless) and to the device core, counter rules, fallback to stateless, structures refused, tampering |
| `switching.test.js` | registry and wire codes, switching on one signer, cross-scheme rejection, hybrid ECDSA + every PQ scheme, counters survive switches, a new curve (P-521 example) registered as classical 0x01 |
| `device.test.js` | doc/APDU.md end to end: LIST_SIGNERS sizes and flags; Blind signing off → B00A; ECDSA = BIP32 and RFC 6979 bytes; ML-DSA keys = host; Falcon cache (6A88 before keygen, one key per variant); HSS test key = host and 34 signatures byte-equal to the host across the tree renewal; SHRINCS slot = reference, stateful leaves byte-equal, forced stateless, fallback, stateless-only slot, 6A84 when the 4 slots are full; hybrid ECDSA + every PQ signer; reject → 6985 with no leaf spent; two-phase RUN and the shared output buffer; malformed APDUs; switching on the device |
| `cli.test.js` | `verify.js` on hybrid bundles of every scheme |

`device.test.js` runs against `lib/device/mock.js` (a software HybridSigner speaking the protocol) by default, and
against the app (last run: HybridSigner TEST_INS ELF with the audit fixes, Nano S+, Speculos 0.27.8: 33 pass, 0 fail, 2 skipped by design,
about 6 min):

```sh
speculos --model nanosp --display headless --api-port 5000 --apdu-port 9999 \
  --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" build/nanos2/bin/app.elf &
HYBRIDSIGNER_SPECULOS=127.0.0.1:9999 HYBRIDSIGNER_SPECULOS_API=http://127.0.0.1:5000 HYBRIDSIGNER_SLOW=1 npm run test:device
HYBRIDSIGNER_HID=1 npm run test:device     # a real device (TEST_INS build), you approve / reject when asked
```

Skipped on Speculos by design: the review-lock check (the TCP transport answers in order, so a second APDU cannot be
sent while one waits; checked on the mock) and HSS exhaustion (about 1000 signatures; checked on the mock).
`HYBRIDSIGNER_SLOW=1` adds the SHRINCS slot test (three keygens on the device).

## Fixtures and tools

- `test/fixtures/mldsa_acvp_keygen.json`: 3 vectors per set from usnistgov/ACVP-Server (internalProjection).
- `test/fixtures/falcon1024_pqclean.json`: 12 PQClean vectors (from ZKNOX-HW-FALCON `js/kat_validation`).
- `test/fixtures/hss_device_core.json`: `tools/hss_core_host.c` + `tools/gen-hss-fixture.mjs` (instructions inside).
- `test/fixtures/shrincs_reference.json`: `tools/shrincs_ref_vectors.py <shrincs-bip @ 0870b89>`.
- `tools/hss_pyhsslms_check.py`: independent HSS verifier.

## Limits

- Falcon: the device keygen is not reproduced in JS, so device tests take the Falcon key from the device; host Falcon
  keys from a mnemonic are not the device's.
- The device HSS key in production is random, so only the test-build key can be compared with the host.
- Stateful keys: one copy per seed. A key restored elsewhere from the same mnemonic does not know which leaves were
  used; signing from both reuses one-time keys.
