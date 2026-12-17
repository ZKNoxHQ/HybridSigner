# Changelog

## [0.2.0] - unreleased

### Added

- ETHSHRINCS (PQ `0x31`): SHRINCS with Keccak-256 in place of SHA-256, as
  verified by `ZKNOX_ethshrincs.sol` (ZKNoxHQ/ethshrincs 0.3.0). Same core
  (`src/crypto/shrincs`, hash chosen per key: portable Keccak-256 with a
  copyable state), same paths, slots, rules and reviews as SHRINCS. Seed label
  `ZKNOX-ETHSHRINCS`. A slot records its hash in a former padding byte (0 =
  SHA-256 for every existing slot): the storage layout and version do not
  change, existing SHRINCS keys are kept.

## [0.1.0] - unreleased

### Added

- First HybridSigner release, forked from ecml-signer (`ledger-guidelines`).
- Pluggable signer registry: ECDSA secp256k1; ML-DSA-44/65/87; Falcon-512/1024;
  HSS; SHRINCS. Signers chosen per request by id and per build by `HS_SIGNERS`.
- Two-phase signing (review, then `RUN` in APDU context) for every scheme.
- Stateful keys (HSS, SHRINCS) in SDK App Storage, counter burned before signing.
- Generic review screens; key creation reviews for stateful schemes.
- Rollback safety: stateful keys retired after an update, restore or cut
  storage write; corrupted App Storage reopened, not erased.
- Counter mirrors (with per-key epochs) in app NVM: an older App Storage
  restored under the installed app retires the keys whose counters went back.
- SHRINCS one-time signatures only after an on-device "key is new" choice.
- Secrets wiped in the HSS and SHRINCS cores and the Falcon key id.
- Reviews show the hardened PQ derivation path.
- `LIST_SIGNERS`, `PQ_KEYGEN`, `PQ_STEP`, `PQ_GET_INFO`, chunked output reads.
