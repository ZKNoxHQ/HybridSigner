// Small byte helpers shared by every module.
import { createHash } from 'node:crypto';

export const hex = (b) => Buffer.from(b).toString('hex');

export function fromHex(h) {
  const s = h.startsWith('0x') ? h.slice(2) : h;
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('invalid hex');
  return new Uint8Array(Buffer.from(s, 'hex'));
}

export const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

export function u8(v) { return Uint8Array.of(v & 0xff); }
export function u16(v) { return Uint8Array.of((v >>> 8) & 0xff, v & 0xff); }
export function u32(v) { return Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff); }
export function u64(v) {
  const out = new Uint8Array(8);
  let x = BigInt(v);
  for (let i = 7; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}
export function readU32(b, off = 0) {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function sha256(...parts) {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

/** Deterministic test bytes: SHA-256 of a label, stretched to n bytes. */
export function testBytes(label, n = 32) {
  const out = new Uint8Array(n);
  for (let i = 0, off = 0; off < n; i++, off += 32) {
    out.set(sha256(Buffer.from(`HybridSigner/test/${label}/${i}`)).subarray(0, Math.min(32, n - off)), off);
  }
  return out;
}

/** Returns a copy of `b` with bit `bit` of byte `i` flipped. */
export function flip(b, i, bit = 0) {
  const c = Uint8Array.from(b);
  c[i] ^= 1 << bit;
  return c;
}
