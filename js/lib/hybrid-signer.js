// HybridSigner on the host: the software twin of the device. One seed, one
// active scheme that can be switched at any time, keys cached per (scheme,
// path). Stateful keys (HSS, SHRINCS) keep their counter in the cache: one
// HybridSigner instance per seed, never two signing with the same key.
import { mnemonicToSeed } from './derive.js';
import { getScheme } from './schemes.js';

export class HybridSigner {
  constructor({ seed, mnemonic, passphrase = '', scheme = 'ml-dsa-44', classical = 'ecdsa-secp256k1' } = {}) {
    if (!seed && !mnemonic) throw new Error('need a seed or a mnemonic');
    this.seed = seed ?? mnemonicToSeed(mnemonic, passphrase);
    this.keys = new Map();
    this.use(scheme);
    this.useClassical(classical);
  }

  /** Switch the post-quantum (or any) signer. */
  use(id) {
    this.scheme = getScheme(id);
    return this;
  }

  useClassical(id) {
    const s = getScheme(id);
    if (s.wire.role !== 'classical') throw new Error(`${id} is not a classical scheme`);
    this.classical = s;
    return this;
  }

  key(path, scheme = this.scheme, opts) {
    const k = `${scheme.id}|${path}|${JSON.stringify(opts ?? null)}`;
    if (!this.keys.has(k)) this.keys.set(k, scheme.deriveKey(this.seed, path, opts));
    return this.keys.get(k);
  }

  getPublicKey(path, { scheme, structure } = {}) {
    const s = scheme ? getScheme(scheme) : this.scheme;
    return this.key(path, s, structure).publicKey;
  }

  sign(path, hash, { scheme, structure, ...opts } = {}) {
    const s = scheme ? getScheme(scheme) : this.scheme;
    const key = this.key(path, s, structure);
    return { scheme: s.id, publicKey: key.publicKey, signature: s.sign(key, hash, opts) };
  }

  /** ECDSA + the active PQ scheme over the same 32-byte hash (HYBRID_SIGN_HASH). */
  signHybrid(path, hash, opts = {}) {
    const ck = this.key(path, this.classical);
    const classical = this.classical.signRecoverable ? this.classical.signRecoverable(ck, hash) : { der: this.classical.sign(ck, hash) };
    return { classical: { scheme: this.classical.id, publicKey: ck.publicKey, ...classical }, pq: this.sign(path, hash, opts) };
  }

  remaining(path, { scheme, structure } = {}) {
    const s = scheme ? getScheme(scheme) : this.scheme;
    return s.stateful ? s.remaining(this.key(path, s, structure)) : Infinity;
  }
}

/** Verifies a bundle from sign() or signHybrid(): both halves must hold. */
export function verifyBundle(hash, bundle) {
  if (bundle.pq) {
    const c = getScheme(bundle.classical.scheme);
    return c.verify(bundle.classical.publicKey, hash, bundle.classical.der) && verifyBundle(hash, bundle.pq);
  }
  return getScheme(bundle.scheme).verify(bundle.publicKey, hash, bundle.signature);
}
