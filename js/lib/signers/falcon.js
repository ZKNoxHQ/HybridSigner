// Falcon-512 / Falcon-1024 (Falcon Round 3 specification; FN-DSA not
// published yet).
//
// Device wire format (ZKNOX-HW-FALCON low-RAM core, the one HybridSigner
// reuses): public key = h as n little-endian uint16; signature = nonce (40)
// then s2 as n little-endian int16 ("raw"). The standard encodings (public
// key 0x00+logn || 14-bit h, compressed signature 0x30+logn || nonce || comp)
// are what @noble/post-quantum produces; both are accepted here and converted.
//
// verifyRaw is an independent implementation of Falcon verification
// (hashToPoint + ||(s1, s2)||^2 <= bound), checked against noble's verifier
// and the PQClean KATs in the tests.
//
// Keys: the device derives a 32-byte seed with SLIP-0010 (key "Falcon-<n>
// seed") and runs its own Falcon keygen on it. That keygen (c-fn-dsa) is not
// reproduced in JS, so a host key from the same mnemonic is NOT the device
// key: device tests read the device public key and verify against it.
import { falcon512 as noble512, falcon1024 as noble1024 } from '@noble/post-quantum/falcon.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { slip10Ed25519 } from '../derive.js';
import { concat } from '../bytes.js';

export const Q = 12289;
export const NONCE_LEN = 40;
// Falcon Round 3 l2bound (floor(beta^2)) for logn 9 and 10.
const BOUND = { 9: 34034726, 10: 70265242 };

/** c = HashToPoint(nonce || msg): SHAKE256, 16-bit big-endian samples t < 5q, t mod q. */
export function hashToPoint(nonce, msg, logn) {
  const n = 1 << logn;
  const out = new Uint16Array(n);
  const xof = shake256.create().update(nonce).update(msg);
  let i = 0;
  while (i < n) {
    const buf = xof.xof(2 * 64);
    for (let j = 0; j < buf.length && i < n; j += 2) {
      const t = (buf[j] << 8) | buf[j + 1];
      if (t < 5 * Q) out[i++] = t % Q;
    }
  }
  return out;
}

/** Negacyclic product a * b mod (X^n + 1, q). a in [0, q), b signed small. */
function polyMul(a, b, n) {
  const acc = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const ai = a[i];
    if (ai === 0) continue;
    for (let j = 0; j < n; j++) {
      const k = i + j;
      if (k < n) acc[k] += ai * b[j];
      else acc[k - n] -= ai * b[j];
    }
  }
  return acc;
}

/**
 * Falcon verification on decoded values. c (uint16 < q), s2 (int16), h (uint16 < q).
 * Accept iff ||s1||^2 + ||s2||^2 <= bound with s1 = c - s2 * h mod q, centred.
 */
export function verifyDecoded(c, s2, h, logn) {
  const n = 1 << logn;
  if (c.length !== n || s2.length !== n || h.length !== n) return false;
  for (let i = 0; i < n; i++) if (h[i] >= Q) return false;
  const prod = polyMul(h, s2, n);
  let norm = 0;
  for (let i = 0; i < n; i++) {
    let s1 = (c[i] - (prod[i] % Q)) % Q;
    if (s1 < 0) s1 += Q;
    if (s1 > (Q - 1) / 2) s1 -= Q;
    norm += s1 * s1 + s2[i] * s2[i];
  }
  return norm <= BOUND[logn];
}

// ---- encodings ---------------------------------------------------------------------------------

export function decodeRawPk(raw, logn) {
  const n = 1 << logn;
  if (raw.length !== 2 * n) throw new Error(`raw Falcon pk must be ${2 * n} bytes`);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const h = new Uint16Array(n);
  for (let i = 0; i < n; i++) {
    h[i] = dv.getUint16(2 * i, true);
    if (h[i] >= Q) throw new Error('raw Falcon pk coefficient >= q');
  }
  return h;
}

export function encodeRawPk(h) {
  const out = new Uint8Array(2 * h.length);
  const dv = new DataView(out.buffer);
  h.forEach((v, i) => dv.setUint16(2 * i, v, true));
  return out;
}

/** Standard public key: header 0x00 + logn, then 14-bit big-endian coefficients. */
export function decodeStdPk(pk, logn) {
  const n = 1 << logn;
  if (pk.length !== 1 + (14 * n) / 8 || pk[0] !== logn) throw new Error('bad Falcon public key encoding');
  const h = new Uint16Array(n);
  let acc = 0, bits = 0, j = 1;
  for (let i = 0; i < n; i++) {
    while (bits < 14) { acc = ((acc << 8) | pk[j++]) >>> 0; bits += 8; }
    bits -= 14;
    h[i] = (acc >>> bits) & 0x3fff;
    acc &= (1 << bits) - 1;
    if (h[i] >= Q) throw new Error('Falcon pk coefficient >= q');
  }
  return h;
}

/** Raw signature: nonce (40) || s2 (n x int16 LE). */
export function decodeRawSig(sig, logn) {
  const n = 1 << logn;
  if (sig.length !== NONCE_LEN + 2 * n) throw new Error(`raw Falcon signature must be ${NONCE_LEN + 2 * n} bytes`);
  const dv = new DataView(sig.buffer, sig.byteOffset, sig.byteLength);
  const s2 = new Int16Array(n);
  for (let i = 0; i < n; i++) s2[i] = dv.getInt16(NONCE_LEN + 2 * i, true);
  return { nonce: sig.slice(0, NONCE_LEN), s2 };
}

export function encodeRawSig(nonce, s2) {
  const out = new Uint8Array(NONCE_LEN + 2 * s2.length);
  out.set(nonce, 0);
  const dv = new DataView(out.buffer);
  s2.forEach((v, i) => dv.setInt16(NONCE_LEN + 2 * i, v, true));
  return out;
}

/** Compressed signature (header 0x30 + logn): sign bit, 7 low bits, unary high part. Strict decoding. */
export function decodeCompressedSig(sig, logn) {
  const n = 1 << logn;
  if (sig.length < 1 + NONCE_LEN || sig[0] !== 0x30 + logn) throw new Error('bad Falcon compressed signature header');
  const nonce = sig.slice(1, 1 + NONCE_LEN);
  const s2 = new Int16Array(n);
  let pos = 1 + NONCE_LEN, acc = 0, bits = 0;
  const bit = () => {
    if (bits === 0) {
      if (pos >= sig.length) throw new Error('truncated Falcon signature');
      acc = sig[pos++]; bits = 8;
    }
    bits--;
    return (acc >> bits) & 1;
  };
  for (let i = 0; i < n; i++) {
    const neg = bit();
    let m = 0;
    for (let k = 0; k < 7; k++) m = (m << 1) | bit();
    let hi = 0;
    while (bit() === 0) { if (++hi > 15) throw new Error('Falcon coefficient out of range'); }
    m |= hi << 7;
    if (neg && m === 0) throw new Error('negative zero in Falcon signature');
    if (m > 2047) throw new Error('Falcon coefficient out of range');
    s2[i] = neg ? -m : m;
  }
  if (acc & ((1 << bits) - 1)) throw new Error('non-zero padding bits in Falcon signature');
  for (; pos < sig.length; pos++) if (sig[pos] !== 0) throw new Error('trailing bytes in Falcon signature');
  return { nonce, s2 };
}

function make(logn, impl) {
  const n = 1 << logn;
  const name = `Falcon-${n}`;
  const decodePk = (pk) => (pk.length === 2 * n ? decodeRawPk(pk, logn) : decodeStdPk(pk, logn));
  const decodeSig = (sig) => (sig.length === NONCE_LEN + 2 * n && sig[0] !== 0x30 + logn ? decodeRawSig(sig, logn) : decodeCompressedSig(sig, logn));
  return {
    id: `falcon-${n}`,
    name,
    family: 'lattice',
    stateful: false,
    logn,
    sizes: { seed: 32, publicKey: 2 * n, signature: NONCE_LEN + 2 * n, stdPublicKey: impl.lengths.publicKey },
    derivation: { kind: 'slip10-ed25519', hmacKey: `${name} seed`, deviceKeygenReproducible: false },

    deriveSeed(seed, path) {
      return slip10Ed25519(seed, path, `${name} seed`).key;
    },
    deriveKey(seed, path) {
      return this.keygen(this.deriveSeed(seed, path));
    },
    /** Host key from a 32-byte seed (noble wants 48 bytes: SHA-512 with a label, truncated). */
    keygen(seed32) {
      if (seed32.length !== 32) throw new Error('Falcon seed must be 32 bytes');
      const k = impl.keygen(sha512(concat(new TextEncoder().encode(`HybridSigner host ${name} keygen`), seed32)).slice(0, 48));
      return { secretKey: k.secretKey, stdPublicKey: k.publicKey, publicKey: encodeRawPk(decodeStdPk(k.publicKey, logn)) };
    },
    /** Signature in the device format (raw); { format: 'compressed' } for the standard one. */
    sign(key, hash, { format = 'raw' } = {}) {
      if (hash.length !== 32) throw new Error('hash must be 32 bytes');
      const comp = impl.sign(hash, key.secretKey);
      if (format === 'compressed') return comp;
      const { nonce, s2 } = decodeCompressedSig(comp, logn);
      return encodeRawSig(nonce, s2);
    },
    /** Accepts raw or standard public keys and raw or compressed signatures. */
    verify(publicKey, hash, sig) {
      try {
        const h = decodePk(publicKey);
        const { nonce, s2 } = decodeSig(sig);
        return verifyDecoded(hashToPoint(nonce, hash, logn), s2, h, logn);
      } catch {
        return false;
      }
    },
    /** noble's verifier (standard encodings only), as a second opinion in tests. */
    verifyNoble(stdPublicKey, hash, compressedSig) {
      try { return impl.verify(compressedSig, hash, stdPublicKey); } catch { return false; }
    },
  };
}

export const falcon512 = make(9, noble512);
export const falcon1024 = make(10, noble1024);
