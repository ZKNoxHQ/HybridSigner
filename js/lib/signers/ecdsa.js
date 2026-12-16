// ECDSA over secp256k1: the classical half of HybridSigner (as ecml-signer's
// ECDSA_SIGN_HASH / HYBRID_SIGN_HASH). Signs a 32-byte hash as is (no
// re-hashing), low-S, RFC 6979 deterministic nonces. Wire format: DER, plus
// the recovery bit v that the device returns beside it.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bip32Secp256k1 } from '../derive.js';

function checkHash(hash) {
  if (!(hash instanceof Uint8Array) || hash.length !== 32) throw new Error('hash must be 32 bytes');
}

export const ecdsaSecp256k1 = {
  id: 'ecdsa-secp256k1',
  name: 'ECDSA secp256k1',
  family: 'ecc',
  curve: 'secp256k1',
  stateful: false,
  sizes: { publicKey: 65, signatureMax: 72 },
  derivation: { kind: 'bip32', curve: 'secp256k1' },

  deriveKey(seed, path) {
    const node = bip32Secp256k1(seed, path);
    return { secretKey: node.privateKey, publicKey: secp256k1.getPublicKey(node.privateKey, false) };
  },

  keygen(secretKey) {
    return { secretKey, publicKey: secp256k1.getPublicKey(secretKey, false) };
  },

  /** DER signature of the 32-byte hash. */
  sign(key, hash) {
    checkHash(hash);
    return secp256k1.sign(hash, key.secretKey, { prehash: false, format: 'der', lowS: true });
  },

  /** DER signature and recovery bit, as the device returns them. */
  signRecoverable(key, hash) {
    checkHash(hash);
    const rec = secp256k1.sign(hash, key.secretKey, { prehash: false, format: 'recovered', lowS: true });
    const sig = secp256k1.Signature.fromBytes(rec, 'recovered');
    return { der: sig.toBytes('der'), v: sig.recovery, compact: sig.toBytes('compact') };
  },

  verify(publicKey, hash, der) {
    if (hash.length !== 32) return false;
    try {
      // lowS: a high-S twin of a valid signature is rejected (malleability)
      return secp256k1.verify(der, hash, publicKey, { prehash: false, format: 'der', lowS: true });
    } catch {
      return false;
    }
  },

  recoverPublicKey(hash, compact, v) {
    const rec = new Uint8Array(65);
    rec[0] = v;
    rec.set(compact, 1);
    return secp256k1.recoverPublicKey(rec, hash, { prehash: false });
  },
};
