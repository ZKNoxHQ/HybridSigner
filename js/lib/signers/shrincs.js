// SHRINCS (draft BIP-363, shrincs-bip v0.2.0 commit 0870b89, the version
// verified on-chain by ZKNoxHQ/ethshrincs and signed by ledger-shrincs).
// pk = pk_seed || sl_root || sf_root (48 bytes). Stateful path: FXMSS tree of
// WOTS+C leaves (unbalanced = shape 0, balanced = shape 1); stateless path:
// SLH-DSA (n = 16, h' = 9, d = 5, FORS k = 10, a = 13), 5777-byte signatures.
//
// Signer: port of ledger-shrincs/src/shrincs/shrincs.c (same byte output).
// Verifier: written from shrincs_verify of the reference (impl/shrincs.py).
// Both are checked against the Python reference and the C core in the tests.
//
// Derivation (ledger-shrincs src/zknox/derive.c): SLIP-0010 ed25519 node with
// the HMAC key "SHRINCS seed", then seed48 = SHA256("ZKNOX-SHRINCS"||0||k||c)
// || SHA256("ZKNOX-SHRINCS"||1||k||c)[0:16]. The standalone app hard-codes the
// path m/44'/9005'/0'/0'/slot'; HybridSigner takes the path from the host.
//
// STATE: a stateful leaf may be used once. sign() advances `state.ctr` before
// computing; past the last leaf it signs statelessly.
import { createHash } from 'node:crypto';
import { concat, equal, u32 } from '../bytes.js';
import { shrincsSeedFromNode, slip10Ed25519 } from '../derive.js';

export const PK_SIZE = 48;
export const SL_SIG_SIZE = 5777;
export const FXMSS_HEIGHT = 255;
export const SHAPE_UNBALANCED = 0;
export const SHAPE_BALANCED = 1;
export const UXMSS_MAX_DEPTH = 32; // device cap (leaf index width identical across BIP revisions)
export const BXMSS_MAX_DEPTH = 12; // device cap (balanced trees are re-hashed at every signature)
const FXMSS_INDEX_BITS = 64; // shrincs-bip v0.2.0

const SL_WOTS_TW_HASH = 0, SL_WOTS_TW_PK = 1, SL_XMSS_TREE = 2, SL_FORS_TREE = 3, SL_FORS_ROOTS = 4,
  SL_WOTS_TW_PRF = 5, SL_FORS_PRF = 6, SF_WOTS_C_HASH = 16, SF_WOTS_C_PK = 17, SF_FXMSS_TREE = 18,
  SF_WOTS_C_PRF = 21, SF_WOTS_C_GRIND = 22;
const WC_CHAINS = 32, WC_SUM = 240, WT_CHAINS = 35, XMSS_H = 9, LAYERS = 5, FORS_H = 13, FORS_K = 10;
const WC_SIZE = 16 * WC_CHAINS;
const XMSS_SIG = 16 * (WT_CHAINS + XMSS_H);
const FORS_SIG = 16 * FORS_K * (FORS_H + 1);
const SF_SIG_MIN = 1 + 16 + 1 + 2 + WC_SIZE + 16;
const SF_SIG_MAX = 1 + 16 + 8 + 2 + WC_SIZE + 16 * FXMSS_HEIGHT;

export const sfSigSize = (depth) => 1 + 16 + Math.ceil(Math.min(depth, 32) / 8) + 2 + WC_SIZE + 16 * depth;

function adrs(height, index, type, w1 = 0, w2 = 0, w3 = 0) {
  const a = new Uint8Array(22);
  a[0] = height;
  let x = BigInt(index);
  for (let i = 8; i >= 1; i--) { a[i] = Number(x & 0xffn); x >>= 8n; }
  a[9] = type;
  a.set(u32(w1), 10);
  a.set(u32(w2), 14);
  a.set(u32(w3), 18);
  return a;
}

/** Tweakable hash context: SHA-256(pk_seed || 0^48 || ...)[:16] from a cached midstate. */
function hasher(pkSeed) {
  const first = new Uint8Array(64);
  first.set(pkSeed);
  const mid = createHash('sha256').update(first);
  return {
    th(a, ...m) {
      const h = mid.copy().update(a);
      for (const x of m) h.update(x);
      return new Uint8Array(h.digest().subarray(0, 16));
    },
    raw(...m) {
      const h = mid.copy();
      for (const x of m) h.update(x);
      return new Uint8Array(h.digest());
    },
  };
}

function base2b(x, b, outLen) {
  const out = new Array(outLen);
  let j = 0, bits = 0, total = 0;
  for (let o = 0; o < outLen; o++) {
    while (bits < b) { total = ((total << 8) | (j < x.length ? x[j] : 0)) >>> 0; j++; bits += 8; }
    bits -= b;
    out[o] = (total >>> bits) & ((1 << b) - 1);
    total &= (1 << bits) - 1;
  }
  return out;
}

const sha = (...p) => { const h = createHash('sha256'); for (const x of p) h.update(x); return new Uint8Array(h.digest()); };

function hmac(key, ...msg) {
  const k = new Uint8Array(64);
  k.set(key);
  const ip = k.map((v) => v ^ 0x36), op = k.map((v) => v ^ 0x5c);
  return sha(op, sha(ip, ...msg));
}

// ---- key ---------------------------------------------------------------------------------------

function checkStructure(shape, depth) {
  if (depth < 1) return false;
  if (shape === SHAPE_UNBALANCED) return depth <= UXMSS_MAX_DEPTH;
  if (shape === SHAPE_BALANCED) return depth <= BXMSS_MAX_DEPTH;
  return false;
}

export function capacity(shape, depth) {
  return shape === SHAPE_UNBALANCED ? depth + 1 : 2 ** depth;
}

export function leafSelect(shape, depth, ctr) {
  if (shape === SHAPE_UNBALANCED) {
    if (ctr === depth) return { index: 0, height: FXMSS_HEIGHT - depth };
    if (ctr < depth) return { index: 1, height: FXMSS_HEIGHT - 1 - ctr };
    return null;
  }
  if (ctr < 2 ** depth) return { index: ctr, height: FXMSS_HEIGHT - depth };
  return null;
}

function treehash(H, leafFn, nodeFn, target, auth) {
  const stack = [];
  for (let leaf = 0; leaf < 2 ** H; leaf++) {
    let node = leafFn(leaf), h = 0, idx = leaf;
    if (auth && idx === (target ^ 1)) auth[0] = node;
    while (stack.length && stack[stack.length - 1].h === h) {
      const left = stack.pop().node;
      h++;
      idx >>>= 1;
      node = nodeFn(h, idx, concat(left, node));
      if (auth && h < H && idx === ((target >>> h) ^ 1)) auth[h] = node;
    }
    stack.push({ node, h });
  }
  return stack[0].node;
}

class Key {
  constructor(seed48, shape, depth) {
    this.skSeed = seed48.slice(0, 16);
    this.skPrf = seed48.slice(16, 32);
    this.pkSeed = seed48.slice(32, 48);
    this.shape = shape;
    this.depth = depth;
    this.H = hasher(this.pkSeed);
  }

  // WOTS+C
  wcSk(height, index, chain) {
    return this.H.th(adrs(height, index, SF_WOTS_C_PRF, ((this.shape << 24) | (this.depth << 16)) >>> 0, chain), this.skSeed);
  }
  wcChain(height, index, chain, start, stop, node) {
    for (let j = start; j < stop; j++) node = this.H.th(adrs(height, index, SF_WOTS_C_HASH, 0, chain, j), node);
    return node;
  }
  wcPk(height, index) {
    const tips = [];
    for (let i = 0; i < WC_CHAINS; i++) tips.push(this.wcChain(height, index, i, 0, 15, this.wcSk(height, index, i)));
    return this.H.th(adrs(height, index, SF_WOTS_C_PK), ...tips);
  }
  fxParent(height, index, lr) {
    return this.H.th(adrs(height, index, SF_FXMSS_TREE), lr);
  }
  uxSpine(from) {
    const d = this.depth;
    let out = this.wcPk(FXMSS_HEIGHT - d, 0);
    for (let q = d; q > from; q--) out = this.fxParent(FXMSS_HEIGHT - (q - 1), 0, concat(out, this.wcPk(FXMSS_HEIGHT - q, 1)));
    return out;
  }
  bxTree(target, auth) {
    const base = FXMSS_HEIGHT - this.depth;
    return treehash(this.depth, (leaf) => this.wcPk(base, leaf), (h, idx, lr) => this.fxParent(base + h, idx, lr), target, auth);
  }
  computeSfRoot() {
    this.sfRoot = this.shape === SHAPE_UNBALANCED ? this.uxSpine(0) : this.bxTree(0, null);
  }

  // WOTS-TW / XMSS
  wtSk(layer, tree, kp, chain) {
    return this.H.th(adrs(layer, tree, SL_WOTS_TW_PRF, kp, chain), this.skSeed);
  }
  wtChain(layer, tree, kp, chain, start, stop, node) {
    for (let j = start; j < stop; j++) node = this.H.th(adrs(layer, tree, SL_WOTS_TW_HASH, kp, chain, j), node);
    return node;
  }
  xmssLeaf(layer, tree, kp) {
    const tips = [];
    for (let i = 0; i < WT_CHAINS; i++) tips.push(this.wtChain(layer, tree, kp, i, 0, 15, this.wtSk(layer, tree, kp, i)));
    return this.H.th(adrs(layer, tree, SL_WOTS_TW_PK, kp), ...tips);
  }
  xmssTree(layer, tree, target, auth) {
    return treehash(XMSS_H, (kp) => this.xmssLeaf(layer, tree, kp), (h, idx, lr) => this.H.th(adrs(layer, tree, SL_XMSS_TREE, 0, h, idx), lr), target, auth);
  }
  computeSlRoot() {
    this.slRoot = this.xmssTree(LAYERS - 1, 0n, 0, null);
  }
  get publicKey() {
    return concat(this.pkSeed, this.slRoot, this.sfRoot);
  }

  signSl(msg, ctx = new Uint8Array(0), optRand = null) {
    if (ctx.length > 255) throw new Error('context too long');
    const pre = Uint8Array.of(0, ctx.length);
    const R = hmac(this.skPrf, optRand ?? this.pkSeed, pre, ctx, this.sfRoot, msg).slice(0, 16);
    const inner = sha(R, this.pkSeed, this.slRoot, pre, ctx, this.sfRoot, msg);
    const digest = sha(R, this.pkSeed, inner, new Uint8Array(4));
    let tree = 0n;
    for (let i = 17; i < 22; i++) tree = (tree << 8n) | BigInt(digest[i]);
    tree &= (1n << 36n) - 1n;
    let leaf = ((digest[22] << 8) | digest[23]) & 511;
    const parts = [Uint8Array.of(0xff), R];
    const fidx = base2b(digest.subarray(0, 17), FORS_H, FORS_K);
    const roots = [];
    for (let i = 0; i < FORS_K; i++) {
      const base = i << FORS_H;
      const sk = (g) => this.H.th(adrs(0, tree, SL_FORS_PRF, leaf, 0, g), this.skSeed);
      const auth = new Array(FORS_H);
      roots.push(treehash(FORS_H, (l) => this.H.th(adrs(0, tree, SL_FORS_TREE, leaf, 0, base + l), sk(base + l)),
        (h, idx, lr) => this.H.th(adrs(0, tree, SL_FORS_TREE, leaf, h, (base >>> h) + idx), lr), fidx[i], auth));
      parts.push(sk(base + fidx[i]), ...auth);
    }
    let node = this.H.th(adrs(0, tree, SL_FORS_ROOTS, leaf), ...roots);
    for (let layer = 0; layer < LAYERS; layer++) {
      const idx = wtIndexes(node);
      for (let i = 0; i < WT_CHAINS; i++) parts.push(this.wtChain(layer, tree, leaf, i, 0, idx[i], this.wtSk(layer, tree, leaf, i)));
      const auth = new Array(XMSS_H);
      node = this.xmssTree(layer, tree, leaf, auth);
      parts.push(...auth);
      leaf = Number(tree & 511n);
      tree >>= 9n;
    }
    return concat(...parts);
  }

  signSf(ctr, msg, ctx = new Uint8Array(0)) {
    if (ctx.length > 255) throw new Error('context too long');
    const sel = leafSelect(this.shape, this.depth, ctr);
    if (!sel) return null;
    const { index, height } = sel;
    const pDepth = FXMSS_HEIGHT - height;
    const leaf9 = new Uint8Array(9);
    leaf9.set(adrs(height, index, 0).subarray(0, 9));
    const pre = Uint8Array.of(0, ctx.length);
    const key = new Uint8Array(64).fill(0xff);
    key.set(this.skPrf);
    const R = hmac(key, this.pkSeed, leaf9, pre, ctx, this.slRoot, msg).slice(0, 16);
    const inner = sha(R, this.pkSeed, this.sfRoot, leaf9, pre, ctx, this.slRoot, msg);
    const digest = sha(R, this.pkSeed, inner, leaf9);
    const { counter, idx } = grind(this.H, height, index, digest);
    const ib = Math.ceil(Math.min(pDepth, 32) / 8);
    const idxBytes = new Uint8Array(ib);
    for (let i = 0; i < ib; i++) idxBytes[i] = Number((BigInt(index) >> BigInt(8 * (ib - 1 - i))) & 0xffn);
    const parts = [Uint8Array.of(height), R, idxBytes, Uint8Array.of(counter >> 8, counter & 0xff)];
    for (let i = 0; i < WC_CHAINS; i++) parts.push(this.wcChain(height, index, i, 0, idx[i], this.wcSk(height, index, i)));
    if (this.shape === SHAPE_BALANCED) {
      const auth = new Array(pDepth);
      this.bxTree(index, auth);
      parts.push(...auth);
    } else {
      const d = this.depth;
      parts.push(ctr < d ? this.uxSpine(ctr + 1) : this.wcPk(FXMSS_HEIGHT - d, 1));
      for (let l = 1; l < pDepth; l++) parts.push(this.wcPk(FXMSS_HEIGHT - (pDepth - l), 1));
    }
    return concat(...parts);
  }
}

function wtIndexes(msg16) {
  const idx = base2b(msg16, 4, 32);
  const c = 32 * 15 - idx.reduce((a, b) => a + b, 0);
  idx.push((c >> 8) & 15, (c >> 4) & 15, c & 15);
  return idx;
}

function grindHash(H, height, index, digest, counter) {
  return H.raw(adrs(height, index, SF_WOTS_C_GRIND).subarray(0, 10), digest, new Uint8Array(8), Uint8Array.of(counter >> 8, counter & 0xff)).subarray(0, 16);
}

function grind(H, height, index, digest) {
  for (let counter = 0; counter < 65536; counter++) {
    const idx = base2b(grindHash(H, height, index, digest, counter), 4, WC_CHAINS);
    if (idx.reduce((a, b) => a + b, 0) === WC_SUM) return { counter, idx };
  }
  throw new Error('WOTS+C grinding exhausted');
}

// ---- public API -----------------------------------------------------------------------------------

/** Key from a 48-byte seed and the FXMSS structure. Keygen costs ~290k SHA-256 (about 1 s). */
export function keygen(seed48, { shape = SHAPE_UNBALANCED, depth = 4, ctr = 0 } = {}) {
  if (seed48.length !== 48) throw new Error('SHRINCS seed must be 48 bytes');
  if (!checkStructure(shape, depth)) throw new Error(`unsupported FXMSS structure: shape ${shape}, depth ${depth}`);
  const k = new Key(seed48, shape, depth);
  k.computeSlRoot();
  k.computeSfRoot();
  return { publicKey: k.publicKey, state: { key: k, ctr, capacity: capacity(shape, depth) } };
}

/**
 * Signs with the next stateful leaf, or statelessly once the tree is exhausted
 * (or when { stateless: true }). The counter moves before the signature exists.
 */
export function sign(state, msg, { stateless = false, ctx, optRand } = {}) {
  if (!stateless && leafSelect(state.key.shape, state.key.depth, state.ctr)) {
    const ctr = state.ctr;
    state.ctr = ctr + 1;
    return state.key.signSf(ctr, msg, ctx);
  }
  return state.key.signSl(msg, ctx, optRand);
}

/** shrincs_verify of the reference: stateful or stateless, decided by the indicator byte. */
export function verify(pk, msg, sig, ctx = new Uint8Array(0)) {
  if (ctx.length > 255 || pk.length !== PK_SIZE || sig.length === 0) return false;
  const pkSeed = pk.subarray(0, 16), slRoot = pk.subarray(16, 32), sfRoot = pk.subarray(32, 48);
  const H = hasher(pkSeed);
  const pre = Uint8Array.of(0, ctx.length);
  const ind = sig[0];
  if (ind === FXMSS_HEIGHT) {
    // SLH-DSA over sf_root || msg
    if (sig.length !== SL_SIG_SIZE) return false;
    const R = sig.subarray(1, 17);
    const digest = sha(R, pkSeed, sha(R, pkSeed, slRoot, pre, ctx, sfRoot, msg), new Uint8Array(4));
    let tree = 0n;
    for (let i = 17; i < 22; i++) tree = (tree << 8n) | BigInt(digest[i]);
    tree %= 1n << 36n;
    let leaf = ((digest[22] << 8) | digest[23]) % 512;
    const fidx = base2b(digest.subarray(0, 17), FORS_H, FORS_K);
    const roots = [];
    let off = 17;
    for (let i = 0; i < FORS_K; i++, off += 16 * (FORS_H + 1)) {
      const ti = i * 2 ** FORS_H + fidx[i];
      let node = H.th(adrs(0, tree, SL_FORS_TREE, leaf, 0, ti), sig.subarray(off, off + 16));
      for (let j = 0; j < FORS_H; j++) {
        const sib = sig.subarray(off + 16 * (j + 1), off + 16 * (j + 2));
        const a = adrs(0, tree, SL_FORS_TREE, leaf, j + 1, ti >>> (j + 1));
        node = (ti >>> j) & 1 ? H.th(a, sib, node) : H.th(a, node, sib);
      }
      roots.push(node);
    }
    let node = H.th(adrs(0, tree, SL_FORS_ROOTS, leaf), ...roots);
    off = 17 + FORS_SIG;
    for (let layer = 0; layer < LAYERS; layer++, off += XMSS_SIG) {
      const idx = wtIndexes(node);
      const tips = [];
      for (let i = 0; i < WT_CHAINS; i++) {
        let x = sig.subarray(off + 16 * i, off + 16 * (i + 1));
        for (let j = idx[i]; j < 15; j++) x = H.th(adrs(layer, tree, SL_WOTS_TW_HASH, leaf, i, j), x);
        tips.push(x);
      }
      node = H.th(adrs(layer, tree, SL_WOTS_TW_PK, leaf), ...tips);
      for (let k = 0; k < XMSS_H; k++) {
        const sib = sig.subarray(off + 16 * (WT_CHAINS + k), off + 16 * (WT_CHAINS + k + 1));
        const a = adrs(layer, tree, SL_XMSS_TREE, 0, k + 1, leaf >>> (k + 1));
        node = (leaf >>> k) & 1 ? H.th(a, sib, node) : H.th(a, node, sib);
      }
      leaf = Number(tree % 512n);
      tree >>= 9n;
    }
    return equal(node, slRoot);
  }
  // stateful
  if (sig.length < SF_SIG_MIN || sig.length > SF_SIG_MAX) return false;
  const height = ind, depth = FXMSS_HEIGHT - height;
  const R = sig.subarray(1, 17);
  const ib = Math.ceil(Math.min(depth, FXMSS_INDEX_BITS) / 8);
  let index = 0n;
  for (let i = 0; i < ib; i++) index = (index << 8n) | BigInt(sig[17 + i]);
  if (depth < FXMSS_INDEX_BITS && index >= 1n << BigInt(depth)) return false;
  const fx = sig.subarray(17 + ib);
  if (fx.length !== 2 + WC_SIZE + 16 * depth) return false;
  const leaf9 = adrs(height, index, 0).subarray(0, 9);
  const digest = sha(R, pkSeed, sha(R, pkSeed, sfRoot, leaf9, pre, ctx, slRoot, msg), leaf9);
  const counter = (fx[0] << 8) | fx[1];
  const idx = base2b(grindHash(H, height, index, digest, counter), 4, WC_CHAINS);
  if (idx.reduce((a, b) => a + b, 0) !== WC_SUM) return false;
  const tips = [];
  for (let i = 0; i < WC_CHAINS; i++) {
    let x = fx.subarray(2 + 16 * i, 2 + 16 * (i + 1));
    for (let j = idx[i]; j < 15; j++) x = H.th(adrs(height, index, SF_WOTS_C_HASH, 0, i, j), x);
    tips.push(x);
  }
  let node = H.th(adrs(height, index, SF_WOTS_C_PK), ...tips);
  for (let level = 0; level < depth; level++) {
    const anc = index >> BigInt(level);
    const sib = fx.subarray(2 + WC_SIZE + 16 * level, 2 + WC_SIZE + 16 * (level + 1));
    const a = adrs(height + level + 1, anc >> 1n, SF_FXMSS_TREE);
    node = anc & 1n ? H.th(a, sib, node) : H.th(a, node, sib);
  }
  return equal(node, sfRoot);
}

export const shrincs = {
  id: 'shrincs',
  name: 'SHRINCS',
  family: 'hash-based',
  stateful: true,
  sizes: { seed: 48, publicKey: PK_SIZE, statelessSignature: SL_SIG_SIZE },
  derivation: { kind: 'slip10-ed25519', hmacKey: 'SHRINCS seed', expand: 'ZKNOX-SHRINCS' },
  defaultStructure: { shape: SHAPE_UNBALANCED, depth: 4 },
  deriveSeed(seed, path) {
    return shrincsSeedFromNode(slip10Ed25519(seed, path, 'SHRINCS seed'));
  },
  deriveKey(seed, path, structure = this.defaultStructure) {
    return keygen(this.deriveSeed(seed, path), structure);
  },
  keygen,
  sign(key, hash, opts) {
    return sign(key.state, hash, opts);
  },
  verify(publicKey, hash, sig) {
    try { return verify(publicKey, hash, sig); } catch { return false; }
  },
  remaining: (key) => Math.max(0, key.state.capacity - key.state.ctr),
};
