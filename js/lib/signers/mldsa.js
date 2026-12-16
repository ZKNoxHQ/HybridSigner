// ML-DSA-44 / 65 / 87 (FIPS 204). The device derives a 32-byte seed xi with
// SLIP-0010 (key "ML-DSA-<L> seed") and runs ML-DSA.KeyGen_internal(xi), so
// @noble/post-quantum's keygen(seed) gives the same key byte for byte. The
// device signs the 32-byte hash with pure ML-DSA and an empty context
// (M' = 0x00 || 0x00 || hash): ml_dsa.verify(sig, hash, pk) checks it, and so
// does ZKNOX_dilithium / ZKNOX_dilithium65 on-chain.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slip10Ed25519 } from '../derive.js';

const IMPL = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };

function make(level) {
  const impl = IMPL[level];
  const name = `ML-DSA-${level}`;
  return {
    id: `ml-dsa-${level}`,
    name,
    family: 'lattice',
    stateful: false,
    level,
    sizes: { seed: 32, publicKey: impl.lengths.publicKey, secretKey: impl.lengths.secretKey, signature: impl.lengths.signature },
    derivation: { kind: 'slip10-ed25519', hmacKey: `${name} seed` },

    deriveSeed(seed, path) {
      return slip10Ed25519(seed, path, `${name} seed`).key;
    },
    deriveKey(seed, path) {
      return this.keygen(this.deriveSeed(seed, path));
    },
    keygen(seed32) {
      if (seed32.length !== 32) throw new Error('ML-DSA seed must be 32 bytes');
      return impl.keygen(seed32);
    },
    /** Hedged by default; { deterministic: true } gives the FIPS 204 deterministic variant. */
    sign(key, hash, { deterministic = false } = {}) {
      if (hash.length !== 32) throw new Error('hash must be 32 bytes');
      return impl.sign(hash, key.secretKey, deterministic ? { extraEntropy: false } : {});
    },
    verify(publicKey, hash, sig) {
      if (publicKey.length !== impl.lengths.publicKey || sig.length !== impl.lengths.signature) return false;
      try {
        return impl.verify(sig, hash, publicKey);
      } catch {
        return false;
      }
    },
  };
}

export const mldsa44 = make(44);
export const mldsa65 = make(65);
export const mldsa87 = make(87);
