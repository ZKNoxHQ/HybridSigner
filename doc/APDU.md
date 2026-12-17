# HybridSigner APDU reference

CLA is `0xE0` for every command. Lc is one byte, so a command carries at most
255 data bytes and a response at most 255 data bytes plus the status word.
All multi-byte integers are **big-endian** unless stated otherwise.

A *path* is always encoded as `len (1) || len × u32 BE`, with `1 ≤ len ≤ 10`.

## Signer ids

| Id | Signer | Kind | pk (B) | max sig (B) |
| --- | --- | --- | --- | --- |
| EC `0x00` | secp256k1 ECDSA (RFC 6979) | classical | 65 | 72 (DER) |
| PQ `0x00` | ML-DSA-44 | stateless | 1312 | 2420 |
| PQ `0x01` | ML-DSA-65 | stateless | 1952 | 3309 |
| PQ `0x02` | ML-DSA-87 | stateless | 2592 | 4627 |
| PQ `0x10` | Falcon-512 | stateless, key cached in NVM | 1024 | 1064 |
| PQ `0x11` | Falcon-1024 | stateless, key cached in NVM | 2048 | 2088 |
| PQ `0x20` | HSS / LMS (SHA-256/192, 2 levels) | stateful, device key | 52 | 5212 |
| PQ `0x30` | SHRINCS | stateful + stateless fallback | 48 | 5777 |
| PQ `0x31` | ETHSHRINCS (SHRINCS with Keccak-256) | stateful + stateless fallback | 48 | 5777 |

`LIST_SIGNERS` returns what a given build actually contains: a build may leave
signers out (Makefile `HS_SIGNERS`), and an id the build lacks answers `B00C`.

### Key derivation

* **secp256k1**: BIP32 on the raw path.
* **ML-DSA, Falcon, SHRINCS**: a 32-byte seed from SLIP-10 (ed25519 mode, so
  every path component must be hardened), with the HMAC key
  `"ML-DSA-44 seed"`, `"ML-DSA-65 seed"`, `"ML-DSA-87 seed"`,
  `"Falcon-512 seed"`, `"Falcon-1024 seed"` or `"SHRINCS seed"`. Each scheme
  therefore gets an independent key on the same path. ML-DSA uses the seed as
  the FIPS 204 `ξ`; Falcon uses it as the keygen seed (ZKNOX-HW-FALCON
  derivation); SHRINCS expands it to 48 bytes as in ZKNOX shrincs-bip.
  ETHSHRINCS uses the same SLIP-10 node (`"SHRINCS seed"`) but the label
  `"ZKNOX-ETHSHRINCS"` instead of `"ZKNOX-SHRINCS"` in that expansion, so the
  two schemes never share a key, even on the same path.
* **HSS**: one random key per device, drawn from the TRNG and kept in
  App Storage (survives app updates). The path is required on the wire but
  ignored. It is not recoverable from the seed phrase.

### Signature formats

* ML-DSA: FIPS 204 pure ML-DSA, empty context, message = the 32-byte hash.
* Falcon: ZKNOX raw format. pk = `h` as `n × u16 LE`; sig = `nonce (40) || s2 as n × i16 LE`.
* HSS: RFC 8554 HSS signature (`Nspk || signed pk || LMS sig`), pk = `L || LMS pk`.
* SHRINCS: shrincs-bip format; stateful sigs are 548 + 16 per level, the
  stateless fallback is 5777 bytes.
* ETHSHRINCS: same format and sizes, every SHA-256 replaced by Keccak-256
  (tweaked hash `Keccak-256(pk_seed || ADRS || M)[:16]` without the 48-byte
  pad, HMAC-Keccak-256): the scheme of `ZKNOX_ethshrincs.sol`
  (ZKNoxHQ/ethshrincs 0.3.0), about 2.5 times cheaper to verify on the EVM.
  Same params, options and flow as SHRINCS. Its keys share the SHRINCS slots
  (`HS_SHRINCS_SLOTS`); a slot records its hash and belongs to one scheme.

## Flow

Signatures and stateful key creation are **two-phase**:

1. A request APDU opens an on-device review. It answers `9000` once the user
   approves, `6985` if they reject.
2. The host sends **`RUN`** as the very next APDU. The device computes and
   answers with lengths; large outputs are then read with `GET_SIG_CHUNK` /
   `GET_PK_CHUNK`.

While a review is on screen every APDU answers `6986`. Any APDU other than
`RUN` after an approval drops it (`RUN` then answers `6986`).

Outputs share one device buffer: reading a public key after a signature (or the
reverse) answers `6986`. Chunks stay readable until the next command that
produces an output.

## Commands

| INS | Name | P1 | P2 |
| --- | --- | --- | --- |
| `03` | GET_VERSION | 0 | 0 |
| `04` | GET_APP_NAME | 0 | 0 |
| `05` | GET_PUBLIC_KEY | 0 silent / 1 show address | EC id |
| `0D` | SET_SETTING (test builds only) | setting (0 = blind signing, 1 = auto review) | value: blind signing 0/1; auto review 0 off, 1 approve, 2 reject, 3 approve + "Stateless only" |
| `11` | PQ_KEYGEN | 0 | PQ id |
| `12` | GET_SIG_CHUNK | chunk index | length |
| `13` | GET_PK_CHUNK | chunk index | length |
| `15` | ECDSA_SIGN_HASH | 0 | EC id |
| `16` | HYBRID_SIGN_HASH | EC id | PQ id |
| `17` | HYBRID_SIGN_USEROP | step 0..3 | PQ id |
| `18` | PQ_SIGN_HASH | 0 | PQ id |
| `19` | PQ_STEP | budget 0..32 | PQ id |
| `1A` | PQ_GET_INFO | 0 | PQ id |
| `1B` | RUN | 0 | 0 |
| `1C` | LIST_SIGNERS | 0 | 0 |

### GET_VERSION `03` / GET_APP_NAME `04`

Response: `major || minor || patch`, and the ASCII name `HybridSigner`.

### GET_PUBLIC_KEY `05`

Data: `path`. With P1 = 1 the Ethereum address is shown and must be approved.
Response: `65 || uncompressed pubkey (65) || 32 || chain code (32)`.

### LIST_SIGNERS `1C`

Response: `n (1) || n × [id (1) || flags (1) || pk_len (2) || sig_max_len (2)] || n_ec (1) || n_ec × id (1)`.

Flags: `0x01` stateful, `0x02` key kept in device storage (Falcon, HSS,
SHRINCS), `0x04` has a stateless mode (SHRINCS), `0x10` device key (HSS, path
ignored). So HSS answers `0x13`, SHRINCS `0x07`, Falcon `0x02`, ML-DSA `0x00`.

### PQ_KEYGEN `11`

Data: `path || params`. Response: `status (1) || pk_len (2)`, status `0` =
key ready (read pk with `GET_PK_CHUNK`), `1` = key being built (call
`PQ_STEP`).

* ML-DSA: params empty. Pure derivation, no prompt.
* Falcon: params empty. The first call per path computes the key (a few
  seconds) and caches it in NVM bound to the path; later calls reload it.
  There is one cache per variant: a KEYGEN on another path replaces it, and
  signing on the old path answers `6A88` until it is generated again. This is
  intended (NVM space); hosts that alternate paths pay the keygen each time.
* HSS, params:
  * empty or `00`: return the existing key, or create one if none exists
    (on-device approval, then `RUN`).
  * `A5`: replace the existing key (on-device approval, then `RUN`). All
    signatures from the old key's remaining leaves are lost.
  * `01 || seed (32)`: deterministic test key, **test builds only**.
  After `RUN` (or when a key is mid-build) the status is `1`; call `PQ_STEP`
  until it reports done.
* SHRINCS, params `shape (1) || depth (1) || start (4)`. `start` is the first
  stateful leaf to use; `FFFFFFFF` makes a stateless-only slot. A new slot
  always asks for on-device approval. When `start` allows one-time
  signatures, the review ends on a choice: **Stateless only** (the prominent,
  safe answer) or **Allow, key is new**. Only the second keeps `start`; the
  host cannot force a stateful slot. The host then sends `RUN`, which
  computes the key in one go (slow, about 287k hashes). Asking again with the
  same path, shape and depth returns the existing slot. 4 slots exist; when
  full, `6A84`.

When approval is needed the KEYGEN APDU itself is answered only after the
review (`9000` or `6985`), and `RUN` returns the `status || pk_len` response.

### PQ_STEP `19`

No data. P1 = work budget (0..32 units; HSS: 1 unit = 1 leaf).
Response: `status (1) || done (2) || total (2) || pk_len (2)`, status `0` =
done (pk readable, `pk_len` set), `1` = more steps needed (`pk_len` = 0).
`6986` if the signer has nothing to build.

### PQ_GET_INFO `1A`

Data: `path`. Response (18 bytes):
`key_state (1) || flags (1) || next (4) || capacity (4) || done (2) || total (2) || pk_len (2) || sig_max_len (2)`

* key_state: `0` none, `1` ready, `2` building (HSS tree renewal pending).
* flags: bits 0..2 as in LIST_SIGNERS, bit 3 (`0x08`) = stateful leaves exhausted.
* next / capacity: next one-time index and total leaves (0 for stateless signers).
* done / total: build progress.

### Signing a hash: `15`, `18`, `16`

Data: `path || hash (32) || [opts (1)]`. `opts` is only accepted when a PQ
signer is involved: bit 0 = use SHRINCS stateless mode.

Bare hashes need **blind signing** enabled in Settings, otherwise `B00A`.
The review shows the signer(s), the path (or "Device key" for HSS), the
one-time index `n of N (k left)` for stateful signers, and the hash.

Errors before the review: `B00C` unknown signer, `6A88` no key yet (Falcon
before KEYGEN, HSS before creation, SHRINCS without a slot for this path),
`B00B` stateful leaves exhausted, `6986` HSS key still building.

### HYBRID_SIGN_USEROP `17`

ERC-4337 v0.7 PackedUserOperation, ECDSA secp256k1 + the PQ signer in P2.
Four APDUs, same P2 throughout, in order:

| P1 | Data |
| --- | --- |
| `00` | `path` |
| `01` | `chainId (32) || entryPoint (20) || sender (20) || nonce (32)` |
| `02` | `hash(initCode) (32) || hash(callData) (32) || accountGasLimits (32) || preVerificationGas (32) || gasFees (32) || hash(paymasterAndData) (32)` |
| `03` | `callData` (≤ 255 bytes, may be empty; must hash to `hash(callData)`) |

The device computes `userOpHash` and signs it with both keys. A callData of
`execute(dest, value, data)` is decoded and shown (an inner ERC-20
`transfer` too); anything else needs blind signing. Any other INS in between
resets the sequence.

### RUN `1B`

No data. Only valid right after an approval.

* After a signing review: `ec_len (1) || DER sig (ec_len) || v (1) || pq_len (2)`.
  With no ECDSA part, `ec_len = 0` and `v = 0`. With no PQ part, `pq_len = 0`.
  Stateful signers spend their index in storage **before** computing: an
  interrupted RUN burns the leaf, it never reuses it.
* After a keygen review: the PQ_KEYGEN response.

### GET_SIG_CHUNK `12` / GET_PK_CHUNK `13`

No data. Returns bytes `[P1 × 255, P1 × 255 + P2)` of the last signature or
public key. `6986` if the buffer holds the other kind or nothing, `6A87` if
the range is out of bounds or P2 = 0.

## Stateful keys after an update, a restore or a cut write

HSS and SHRINCS state lives in App Storage, which survives app updates and
can be restored from a Ledger Live backup, so a stored counter may be older
than the key's real use. At start-up, before serving any APDU, the app
retires every stateful key when:

* its own NVM is fresh (every update, reinstall or restore erases it), or
* the App Storage was found corrupted (a write cut by a power loss). The data
  is reopened, never erased.

Each stateful counter (HSS q, each SHRINCS slot's next counter) is also
mirrored, with a random per-key epoch, in the app's own NVM, written before
the App Storage. A key whose stored epoch differs from its mirror or whose
counter is below it (an older App Storage restored onto the installed app) is
retired the same way, at start-up and again before each stateful signature.
Until the start-up check has completed, stateful signing answers `6986`.

Retired means: HSS is exhausted (signing answers `B00B`; `PQ_KEYGEN` with
`A5` makes a new key after on-device approval), and every SHRINCS slot is
stateless-only (it keeps signing with 5777-byte signatures). `PQ_GET_INFO`
shows it as flag bit 3. Rotate an HSS account key before updating the app.

## Review screens

The review shows the path the keys really come from: for a hybrid signature
`Path` (ECDSA, as sent) and `PQ path` (every component hardened, as SLIP-10
derives it) when they differ; for a PQ-only signature or key the hardened path.

## Status words

| SW | Meaning |
| --- | --- |
| `9000` | OK |
| `6985` | Rejected by the user |
| `6986` | Wrong state: review pending, no approval for RUN, output not available, key building |
| `6A80` | Bad data (bad params, bad UserOp field) |
| `6A84` | No free SHRINCS slot |
| `6A86` | Bad P1 / P2 |
| `6A87` | Bad data length |
| `6A88` | No key for this signer / path yet |
| `6D00` | Unknown INS |
| `6E00` | Bad CLA |
| `B00A` | Blind signing disabled |
| `B00B` | Stateful key exhausted |
| `B00C` | Signer not in this build |
| `6600` | Internal / crypto error |
