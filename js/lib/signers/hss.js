// HSS (RFC 8554 / RFC 9858 / SP 800-208), two levels of LMS_SHA256_M24_H5 /
// LMOTS_SHA256_N24_W2: the parameter set of the ZKNOX Keycard applet
// keycard-hss 0.1.0 and the ZKNOX-HSS Ledger app (ledger-hss/src/hss_core.c).
// 1024 signatures, public key 52 bytes, signature 5212 bytes.
//
// Signer: mirrors the device byte for byte. Every secret (I and SEED of each
// tree, C of each signature) is rnd(label, index) = SHA-256(seed32 ||
// u8(label) || u16(index))[0:len], the construction of the device's test key.
// The seed32 is either a test seed or (HybridSigner) the SLIP-0010 node key
// for "HSS seed".
//
// Verifier: written from RFC 8554 (algorithms 6a, 4b, 6), generic over the
// encoded types, accepting only the types above (strict lengths).
//
// STATE: the signer is stateful. `state.q` is the next leaf; sign() advances
// it BEFORE returning, and never signs twice with one index. A key restored
// elsewhere from the same seed does not know q: never sign from two places.
import { createHash } from 'node:crypto';
import { concat, equal, readU32, u16, u32, u8 } from '../bytes.js';
import { slip10Ed25519 } from '../derive.js';

export const N = 24;
export const P = 101; // LMOTS_SHA256_N24_W2: 96 + 5 checksum digits
export const W = 2;
export const LS = 6;
export const H = 5;
export const LEAVES = 1 << H;
export const LEVELS = 2;
export const MAX_SIGS = LEAVES * LEAVES;
export const LMS_TYPE = 0x0a; // LMS_SHA256_M24_H5
export const OTS_TYPE = 0x06; // LMOTS_SHA256_N24_W2
export const PK_LEN = 4 + 4 + 4 + 16 + N; // 52
const LMOTS_SIG_LEN = 4 + N + P * N; // 2452
const LMS_SIG_LEN = 4 + LMOTS_SIG_LEN + 4 + H * N; // 2580
const LMS_PUB_LEN = 4 + 4 + 16 + N; // 48
export const SIG_LEN = 4 + LMS_SIG_LEN + LMS_PUB_LEN + LMS_SIG_LEN; // 5212

const D_PBLC = 0x8080, D_MESG = 0x8181, D_LEAF = 0x8282, D_INTR = 0x8383;
// rnd labels (ledger-hss/src/main.c RND_*)
export const RND = { TOP_I: 0, TOP_SEED: 1, BOTTOM_I: 2, BOTTOM_SEED: 3, TREE_SIG_C: 4, SIG_C: 5 };

const Hn = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest().subarray(0, N));
};

// ---- primitives (RFC 8554) ---------------------------------------------------------------------

function coef(S, i) {
  // w = 2: digit i of the byte string S
  return (S[(i * W) >> 3] >> (8 - (W * (i % (8 / W)) + W))) & ((1 << W) - 1);
}

/** Q || Cksm(Q) (RFC 8554 section 4.4), w = 2, ls = 6. */
function withChecksum(Qd) {
  let sum = 0;
  for (let i = 0; i < (N * 8) / W; i++) sum += (1 << W) - 1 - coef(Qd, i);
  return concat(Qd, u16((sum << LS) & 0xffff));
}

function chain(I, q, i, x, from, to) {
  let tmp = x;
  for (let j = from; j < to; j++) tmp = Hn(I, u32(q), u16(i), u8(j), tmp);
  return tmp;
}

function otsSecret(tree, q, i) {
  return Hn(tree.I, u32(q), u16(i), u8(0xff), tree.seed);
}

function otsPublic(tree, q) {
  const h = createHash('sha256').update(tree.I).update(u32(q)).update(u16(D_PBLC));
  for (let i = 0; i < P; i++) h.update(chain(tree.I, q, i, otsSecret(tree, q, i), 0, (1 << W) - 1));
  return new Uint8Array(h.digest().subarray(0, N));
}

function otsSign(tree, q, C, msg) {
  const Qc = withChecksum(Hn(tree.I, u32(q), u16(D_MESG), C, msg));
  const y = [];
  for (let i = 0; i < P; i++) y.push(chain(tree.I, q, i, otsSecret(tree, q, i), 0, coef(Qc, i)));
  return concat(u32(OTS_TYPE), C, ...y);
}

/** Builds a whole LMS tree: nodes[r] for r in 1 .. 2^(H+1) - 1. */
function buildTree(tree) {
  const nodes = new Array(2 * LEAVES);
  for (let q = 0; q < LEAVES; q++) {
    nodes[LEAVES + q] = Hn(tree.I, u32(LEAVES + q), u16(D_LEAF), otsPublic(tree, q));
  }
  for (let r = LEAVES - 1; r >= 1; r--) {
    nodes[r] = Hn(tree.I, u32(r), u16(D_INTR), nodes[2 * r], nodes[2 * r + 1]);
  }
  return nodes;
}

const lmsPublic = (tree) => concat(u32(LMS_TYPE), u32(OTS_TYPE), tree.I, tree.nodes[1]);

function lmsSign(tree, q, C, msg) {
  const path = [];
  for (let r = LEAVES + q, k = 0; k < H; k++, r >>= 1) path.push(tree.nodes[r ^ 1]);
  return concat(u32(q), otsSign(tree, q, C, msg), u32(LMS_TYPE), ...path);
}

// ---- signer ------------------------------------------------------------------------------------

export function rnd(seed32, label, index, len) {
  return createHash('sha256').update(seed32).update(u8(label)).update(u16(index)).digest().subarray(0, len);
}

function makeTree(seed32, labelI, labelSeed, index) {
  const tree = { I: new Uint8Array(rnd(seed32, labelI, index, 16)), seed: new Uint8Array(rnd(seed32, labelSeed, index, N)) };
  tree.nodes = buildTree(tree);
  return tree;
}

/** Key from a 32-byte seed. The state object is the whole signer: keep exactly one copy. */
export function keygen(seed32) {
  if (seed32.length !== 32) throw new Error('HSS seed must be 32 bytes');
  const top = makeTree(seed32, RND.TOP_I, RND.TOP_SEED, 0);
  const state = { seed32: Uint8Array.from(seed32), q: 0, top, bottom: null, bottomIndex: -1, treeSig: null };
  return { publicKey: concat(u32(LEVELS), lmsPublic(top)), state };
}

function ensureBottom(state, t) {
  if (state.bottomIndex === t) return;
  state.bottom = makeTree(state.seed32, RND.BOTTOM_I, RND.BOTTOM_SEED, t);
  // leaf t of the top tree signs the public key of bottom tree t
  state.treeSig = lmsSign(state.top, t, rnd(state.seed32, RND.TREE_SIG_C, t, N), lmsPublic(state.bottom));
  state.bottomIndex = t;
}

export function remaining(state) {
  return MAX_SIGS - state.q;
}

/** Signs msg (any length; HybridSigner passes the 32-byte hash) with the next index. */
export function sign(state, msg) {
  if (state.q >= MAX_SIGS) throw new Error('HSS key exhausted');
  const q = state.q;
  state.q = q + 1; // the index is spent before anything is computed
  const t = q >> H;
  ensureBottom(state, t);
  const sig1 = lmsSign(state.bottom, q & (LEAVES - 1), rnd(state.seed32, RND.SIG_C, q, N), msg);
  return concat(u32(LEVELS - 1), state.treeSig, lmsPublic(state.bottom), sig1);
}

// ---- verifier (RFC 8554 algorithms 6a, 4b, 6) --------------------------------------------------

function lmsCandidateRoot(pubType, otsType, I, msg, sig) {
  // sig = u32 q || LMOTS sig || u32 LMS type || path
  if (sig.length !== LMS_SIG_LEN) return null;
  const q = readU32(sig, 0);
  if (readU32(sig, 4) !== otsType || otsType !== OTS_TYPE) return null;
  const C = sig.subarray(8, 8 + N);
  const y = sig.subarray(8 + N, 8 + N + P * N);
  if (readU32(sig, 4 + LMOTS_SIG_LEN) !== pubType || pubType !== LMS_TYPE) return null;
  if (q >= LEAVES) return null;
  const path = sig.subarray(8 + LMOTS_SIG_LEN, LMS_SIG_LEN);
  // algorithm 4b: candidate OTS public key
  const Qc = withChecksum(Hn(I, u32(q), u16(D_MESG), C, msg));
  const h = createHash('sha256').update(I).update(u32(q)).update(u16(D_PBLC));
  for (let i = 0; i < P; i++) h.update(chain(I, q, i, y.subarray(i * N, (i + 1) * N), coef(Qc, i), (1 << W) - 1));
  const Kc = new Uint8Array(h.digest().subarray(0, N));
  // algorithm 6a: climb the tree
  let nodeNum = LEAVES + q;
  let tmp = Hn(I, u32(nodeNum), u16(D_LEAF), Kc);
  for (let i = 0; i < H; i++) {
    const sib = path.subarray(i * N, (i + 1) * N);
    tmp = nodeNum & 1 ? Hn(I, u32(nodeNum >> 1), u16(D_INTR), sib, tmp) : Hn(I, u32(nodeNum >> 1), u16(D_INTR), tmp, sib);
    nodeNum >>= 1;
  }
  return tmp;
}

function lmsVerify(lmsPub, msg, sig) {
  if (lmsPub.length !== LMS_PUB_LEN) return false;
  const root = lmsCandidateRoot(readU32(lmsPub, 0), readU32(lmsPub, 4), lmsPub.subarray(8, 24), msg, sig);
  return root !== null && equal(root, lmsPub.subarray(24));
}

/** HSS verification (RFC 8554 section 6.3), L = 2 and the types above only. */
export function verify(publicKey, msg, sig) {
  if (publicKey.length !== PK_LEN || readU32(publicKey, 0) !== LEVELS) return false;
  if (sig.length !== SIG_LEN || readU32(sig, 0) !== LEVELS - 1) return false;
  const sig0 = sig.subarray(4, 4 + LMS_SIG_LEN);
  const pub1 = sig.subarray(4 + LMS_SIG_LEN, 4 + LMS_SIG_LEN + LMS_PUB_LEN);
  const sig1 = sig.subarray(4 + LMS_SIG_LEN + LMS_PUB_LEN);
  if (readU32(pub1, 0) !== LMS_TYPE || readU32(pub1, 4) !== OTS_TYPE) return false;
  return lmsVerify(publicKey.subarray(4), pub1, sig0) && lmsVerify(pub1, msg, sig1);
}

/** Global index of a signature: 32 * q_top + q_bottom. */
export function signatureIndex(sig) {
  return readU32(sig, 4) * LEAVES + readU32(sig, 4 + LMS_SIG_LEN + LMS_PUB_LEN);
}

export const hss = {
  id: 'hss',
  name: 'HSS',
  family: 'hash-based',
  stateful: true,
  capacity: MAX_SIGS,
  sizes: { seed: 32, publicKey: PK_LEN, signature: SIG_LEN },
  params: { levels: LEVELS, lms: 'LMS_SHA256_M24_H5', lmots: 'LMOTS_SHA256_N24_W2' },
  derivation: { kind: 'slip10-ed25519', hmacKey: 'HSS seed' },
  deriveSeed(seed, path) {
    return slip10Ed25519(seed, path, 'HSS seed').key;
  },
  deriveKey(seed, path) {
    return keygen(this.deriveSeed(seed, path));
  },
  keygen,
  sign(key, hash) {
    return sign(key.state, hash);
  },
  verify(publicKey, hash, sig) {
    try { return verify(publicKey, hash, sig); } catch { return false; }
  },
  remaining: (key) => remaining(key.state),
};
