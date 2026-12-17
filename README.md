# HybridSigner

A Ledger app that signs with a classical key, a post-quantum key, or both at
once, behind one on-device review. It is built on
[ZKNoxHQ/ecml-signer](https://github.com/ZKNoxHQ/ecml-signer) (branch
`ledger-guidelines`) and keeps its key derivation.

| Signer | Id | Notes |
| --- | --- | --- |
| ECDSA secp256k1 | EC `0x00` | BIP32, RFC 6979 |
| ML-DSA-44 / 65 / 87 | PQ `0x00` / `0x01` / `0x02` | FIPS 204 pure, SDK implementation |
| Falcon-512 / 1024 | PQ `0x10` / `0x11` | ZKNOX-HW-FALCON, key cached in NVM per path |
| HSS (LMS) | PQ `0x20` | stateful, random device key, ledger-hss core |
| SHRINCS | PQ `0x30` | stateful with stateless fallback, shrincs-bip core |
| ETHSHRINCS | PQ `0x31` | SHRINCS with Keccak-256 (EVM verifier ZKNOX_ethshrincs), same core |

The wire protocol is in [doc/APDU.md](doc/APDU.md). Every signature is
two-phase: a request opens the review, then `RUN` computes it and the host
reads large outputs in 255-byte chunks.

## Switching signers

The host picks the signer per request with an id in P1/P2, so one install
serves every scheme; `LIST_SIGNERS` (`0x1C`) says which ones a build has.

At build time, choose the PQ signers with `HS_SIGNERS`:

```sh
make BOLOS_SDK=$NANOSP_SDK HS_SIGNERS="MLDSA44 FALCON512 HSS"
make BOLOS_SDK=$NANOX_SDK HS_SIGNERS_NANOX="MLDSA65 HSS"   # Nano X only
```

## RAM

Peak app stack per operation, measured under Speculos with
`DEBUG_OS_STACK_CONSUMPTION=1` (`tools/speculos/stack.py`; Speculos runs the
crypto syscalls on the app stack, so these are upper bounds):

| Operation | Stack (B) |
| --- | --- |
| ECDSA sign | 1.2 K |
| ML-DSA-44/65/87 keygen / hybrid sign | 10.2 K / 17.0 K |
| Falcon-512/1024 keygen / hybrid sign | 23.9 K / 23.0 K |
| HSS build / sign | 0.9 K / 1.0 K |
| SHRINCS keygen / stateful / stateless sign | 1.9 K / 1.8 K / 2.3 K |

| Device | Stack available | Signers |
| --- | --- | --- |
| Nano S+ | 30.3 K | all |
| Nano X | 18.3 K | all but Falcon |
| Stax, Flex | 25.5 K | all |
| Apex P | 29.5 K | all (not runnable in Speculos 0.27.8; same code as Flex) |

## Adding a signer

* **Post-quantum or hash-based**: write `src/signers/pq_<scheme>.c` exporting
  an `hs_pq_signer_t` (see `src/signers/signer.h`: `keygen`, `prepare`,
  `sign`, and for stateful schemes `step`/`info`), give it an id in
  `signer.h`, a line in `src/signers/registry.c` and a name in `HS_SIGNERS`.
  Derive seeds with `hs_slip10_node()` and a new HMAC key string so the scheme
  gets keys independent from the others.
* **Another elliptic curve**: add an entry to `EC_SIGNERS` in
  `src/signers/ec_signers.c` and the curve to `CURVE_APP_LOAD_PARAMS` in the
  Makefile. The OS must support the curve (e.g. secp256r1, secp384r1,
  secp521r1); curves wider than 256 bits need the generic
  `bip32_derive_*` helpers instead of the `_256` ones.

The UI, the two-phase flow, chunked output and stateful bookkeeping are
shared, so a new signer needs no handler or UI code.

## Key derivation

* secp256k1: BIP32 on the given path.
* ML-DSA, Falcon, SHRINCS: SLIP-10 (ed25519 mode, hardened paths) with a
  per-scheme HMAC key (`"ML-DSA-65 seed"`, `"Falcon-512 seed"`, ...), as in
  ecml-signer and ZKNOX-HW-FALCON.
* HSS: one random key per device from the TRNG, kept in App Storage so app
  updates do not lose its counter. It cannot be restored from the seed phrase.

## Stateful keys

HSS and SHRINCS spend their one-time index in storage *before* computing a
signature, so an interrupted signature burns an index and never reuses one.
After an app update, a backup restore or a corrupted storage write, every
stateful key is retired at start-up: HSS stops signing until a new key is
created, SHRINCS slots become stateless-only (doc/APDU.md). A new SHRINCS slot
allows one-time signatures only if the user says on the device that the key
is brand-new. `tools/speculos/rollback.py` tests all of this.

## Build and test

```sh
make BOLOS_SDK=$NANOSP_SDK TEST_INS=1      # test build for Speculos
speculos --model nanosp build/nanos2/bin/app.elf --seed "<mnemonic>" &
python3 tools/speculos/smoke.py           # every signer, verified on the host
```

JavaScript host library and test suite (every signer, mock device or
Speculos): see [js/README.md](js/README.md).

```sh
cd js && npm ci && npm test                       # host + mock device
```

`TEST_INS=1` (implied by `DEBUG=1`) adds the `SET_SETTING` APDU (blind
signing without the Settings UI; "auto review", where the device answers its
own review screens so the tests run unattended) and a deterministic HSS test
key; never ship it. Host verifiers for Falcon and HSS are in `tools/speculos/`.
