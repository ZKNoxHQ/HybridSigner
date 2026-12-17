// A software HybridSigner speaking hybrid-signer/doc/APDU.md on the host
// signers. The device test suite runs on it without hardware or Speculos, and
// it is an executable reading of the spec: review gate, Blind signing, two-phase
// RUN, shared output buffer, HSS device key (random or test seed) with builds
// and renewals, Falcon keys cached per path, SHRINCS slots.
import { randomBytes } from 'node:crypto';
import { getScheme, schemeByWire } from '../schemes.js';
import { bip32Secp256k1 } from '../derive.js';
import * as HSS from '../signers/hss.js';
import * as SHRINCS from '../signers/shrincs.js';
import { APP_NAME, AUTO_REVIEW, CHUNK, CLA, FLAGS, HSS_PARAMS, INS, KEY_STATE, SETTING, SIGN_OPTS, SW } from './protocol.js';

const u16 = (v) => [(v >> 8) & 0xff, v & 0xff];
const u32 = (v) => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const fail = (sw) => Object.assign(new Error(`SW ${sw.toString(16)}`), { sw });
const HSS_BUILD_STEPS = 2; // steps the mock needs to build or renew (the device: one leaf per budget unit)
const SHRINCS_SLOTS = 4;

function readPath(data) {
  const n = data[0];
  if (data.length < 1 || n < 1 || n > 10 || data.length < 1 + 4 * n) throw fail(SW.WRONG_LENGTH);
  const comps = [];
  for (let i = 0; i < n; i++) comps.push(((data[1 + 4 * i] << 24) | (data[2 + 4 * i] << 16) | (data[3 + 4 * i] << 8) | data[4 + 4 * i]) >>> 0);
  const path = 'm' + comps.map((c) => '/' + (c & 0x7fffffff) + (c & 0x80000000 ? "'" : '')).join('');
  return { path, rest: data.subarray(1 + 4 * n) };
}

function bySigner(role, code) {
  try { return schemeByWire(role, code); } catch { throw fail(SW.SIGNER_UNAVAILABLE); }
}

export class MockHybridSigner {
  constructor({ seed, blindSigning = false } = {}) {
    this.seed = seed;
    this.blindSigning = blindSigning;
    this.autoReview = AUTO_REVIEW.OFF; // SET_SETTING 01: reviews answered at once, nothing on screen
    this.review = null; // { resolve, request } while the review is on screen
    this.approved = null; // the approved request, valid for the next APDU only (RUN)
    this.out = null; // { kind: 'pk' | 'sig', buf }
    this.falcon = new Map(); // `${id}|${path}` -> key
    this.hss = { key: null, phase: 'empty', steps: 0 }; // phase: empty | building | ready | renew
    this.slots = []; // SHRINCS { path, shape, depth, key }
  }

  /** The reviewer: approves or rejects the review on screen. */
  async resolveReview(approve, { choice = 'stateful' } = {}) {
    for (let i = 0; i < 200 && !this.review; i++) await new Promise((r) => setImmediate(r));
    if (!this.review) throw new Error('no review open');
    const { resolve, request } = this.review;
    this.review = null;
    resolve(this.decide(request, approve, choice));
  }

  /** The user's answer to a review: 9000 (RUN may follow) or 6985. */
  decide(request, approve, choice) {
    // SHRINCS stateful slot: the device asks "Allow, key is new" or "Stateless only"
    if (approve && request.kind === 'keygen' && request.s.id === 'shrincs' && choice === 'stateless') {
      request.params = { ...request.params, start: 0xffffffff };
    }
    if (approve) this.approved = request;
    return { data: new Uint8Array(0), sw: approve ? SW.OK : SW.REJECTED };
  }

  async exchange(cla, ins, p1, p2, data = new Uint8Array(0)) {
    if (this.review) return { data: new Uint8Array(0), sw: SW.STATE };
    if (cla !== CLA) return { data: new Uint8Array(0), sw: SW.CLA_NOT_SUPPORTED };
    const approved = this.approved;
    this.approved = null; // any APDU drops an approval; RUN consumes it
    try {
      const r = this.handle(ins, p1, p2, Uint8Array.from(data), approved);
      return r instanceof Promise ? r : { data: Uint8Array.from(r ?? []), sw: SW.OK };
    } catch (e) {
      if (!e.sw) throw e;
      return { data: new Uint8Array(0), sw: e.sw };
    }
  }

  openReview(request) {
    if (this.autoReview !== AUTO_REVIEW.OFF) {
      // test builds: answered as the user would, nothing drawn
      const approve = this.autoReview !== AUTO_REVIEW.REJECT;
      return Promise.resolve(this.decide(request, approve, this.autoReview === AUTO_REVIEW.APPROVE_STATELESS ? 'stateless' : 'stateful'));
    }
    return new Promise((resolve) => { this.review = { resolve, request }; });
  }

  output(kind, buf) {
    this.out = { kind, buf };
  }

  // ---- per signer ---------------------------------------------------------------------------

  hssPublic() {
    return this.hss.key.publicKey;
  }

  hssNewKey(seed32) {
    this.hss = { key: HSS.keygen(seed32 ?? randomBytes(32)), phase: 'building', steps: 0 };
  }

  slotOf(path) {
    return this.slots.find((s) => s.path === path);
  }

  info(s, path) {
    const flags = (s.stateful ? FLAGS.STATEFUL : 0) | (s.id.startsWith('falcon') || s.id === 'hss' ? FLAGS.NVM_KEY : 0) |
      (s.id === 'shrincs' ? FLAGS.STATELESS_MODE | FLAGS.NVM_KEY : 0) | (s.id === 'hss' ? FLAGS.DEVICE_KEY : 0);
    let state = KEY_STATE.READY, next = 0, cap = 0, done = 0, total = 0, pkLen = s.sizes.publicKey;
    const sigMax = s.id === 'shrincs' ? SHRINCS.SL_SIG_SIZE : s.sizes.signature;
    let exhausted = false;
    if (s.id.startsWith('falcon') && !this.falcon.has(`${s.id}|${path}`)) state = KEY_STATE.NONE;
    if (s.id === 'hss') {
      const h = this.hss;
      state = h.phase === 'empty' ? KEY_STATE.NONE : h.phase === 'ready' ? KEY_STATE.READY : KEY_STATE.BUILDING;
      if (h.key) { next = h.key.state.q; cap = HSS.MAX_SIGS; exhausted = next >= HSS.MAX_SIGS; }
      if (h.phase === 'building' || h.phase === 'renew') { done = h.steps; total = HSS_BUILD_STEPS; }
    }
    if (s.id === 'shrincs') {
      const slot = this.slotOf(path);
      if (!slot) state = KEY_STATE.NONE;
      else { next = slot.key.state.ctr >>> 0; cap = slot.key.state.capacity; exhausted = next >= cap; }
    }
    if (state === KEY_STATE.NONE) pkLen = 0;
    return [state, flags | (exhausted ? FLAGS.EXHAUSTED : 0), ...u32(next), ...u32(cap), ...u16(done), ...u16(total), ...u16(pkLen), ...u16(sigMax)];
  }

  keygen(s, path, params) {
    const done = (pk) => { this.output('pk', pk); return [0, ...u16(pk.length)]; };
    switch (s.id) {
      case 'ml-dsa-44': case 'ml-dsa-65': case 'ml-dsa-87':
        if (params.length) throw fail(SW.BAD_DATA);
        return done(s.deriveKey(this.seed, path).publicKey);
      case 'falcon-512': case 'falcon-1024': {
        if (params.length) throw fail(SW.BAD_DATA);
        const id = `${s.id}|${path}`;
        // the device caches one key per Falcon variant, bound to its path
        if (!this.falcon.has(id)) {
          for (const k of [...this.falcon.keys()]) if (k.startsWith(`${s.id}|`)) this.falcon.delete(k);
          this.falcon.set(id, s.deriveKey(this.seed, path));
        }
        return done(this.falcon.get(id).publicKey);
      }
      case 'hss': {
        const mode = params.length ? params[0] : HSS_PARAMS.KEEP;
        if (mode === HSS_PARAMS.KEEP) {
          if (params.length > 1) throw fail(SW.BAD_DATA);
          if (this.hss.phase === 'empty') this.hssNewKey();
          if (this.hss.phase === 'building') return [1, 0, 0];
          return done(this.hssPublic());
        }
        if (mode === HSS_PARAMS.REPLACE ? params.length !== 1 : mode === HSS_PARAMS.TEST ? params.length !== 33 : true) throw fail(SW.BAD_DATA);
        const request = { kind: 'keygen', s, path, params };
        if (this.hss.phase === 'empty') return this.runKeygen(request);
        return this.openReview(request);
      }
      case 'shrincs': {
        if (params.length !== 6) throw fail(SW.WRONG_LENGTH);
        const shape = params[0], depth = params[1];
        const start = ((params[2] << 24) | (params[3] << 16) | (params[4] << 8) | params[5]) >>> 0;
        const slot = this.slotOf(path);
        if (slot) {
          if (slot.shape !== shape || slot.depth !== depth) throw fail(SW.BAD_DATA);
          return done(slot.key.publicKey);
        }
        if (shape > 1 || depth < 1 || (shape === 0 && depth > SHRINCS.UXMSS_MAX_DEPTH) || (shape === 1 && depth > SHRINCS.BXMSS_MAX_DEPTH)) throw fail(SW.BAD_DATA);
        if (this.slots.length >= SHRINCS_SLOTS) throw fail(SW.NO_SHRINCS_SLOT);
        return this.openReview({ kind: 'keygen', s, path, params: { shape, depth, start } });
      }
      default:
        throw fail(SW.SIGNER_UNAVAILABLE);
    }
  }

  /** After a keygen approval (or an HSS creation that needs none). */
  runKeygen({ s, path, params }) {
    if (s.id === 'hss') {
      this.hssNewKey(params[0] === HSS_PARAMS.TEST ? params.subarray(1) : null);
      return [1, 0, 0];
    }
    const key = SHRINCS.keygen(s.deriveSeed(this.seed, path), { shape: params.shape, depth: params.depth, ctr: params.start });
    this.slots.push({ path, shape: params.shape, depth: params.depth, key });
    this.output('pk', key.publicKey);
    return [0, ...u16(48)];
  }

  checkCanSign(s, path) {
    if (s.id.startsWith('falcon') && !this.falcon.has(`${s.id}|${path}`)) throw fail(SW.NO_KEY);
    if (s.id === 'hss') {
      if (this.hss.phase === 'empty') throw fail(SW.NO_KEY);
      if (this.hss.key.state.q >= HSS.MAX_SIGS) throw fail(SW.EXHAUSTED);
      if (this.hss.phase !== 'ready') throw fail(SW.STATE);
    }
    if (s.id === 'shrincs' && !this.slotOf(path)) throw fail(SW.NO_KEY);
  }

  pqSign(s, path, hash, opts) {
    switch (s.id) {
      case 'hss': {
        const sig = HSS.sign(this.hss.key.state, hash);
        const q = this.hss.key.state.q;
        if (q % 32 === 0 && q < HSS.MAX_SIGS) this.hss = { ...this.hss, phase: 'renew', steps: 0 };
        return sig;
      }
      case 'shrincs':
        return SHRINCS.sign(this.slotOf(path).key.state, hash, { stateless: !!(opts & SIGN_OPTS.SHRINCS_STATELESS) });
      case 'falcon-512': case 'falcon-1024':
        return s.sign(this.falcon.get(`${s.id}|${path}`), hash);
      default:
        return s.sign(s.deriveKey(this.seed, path), hash);
    }
  }

  // ---- dispatcher ---------------------------------------------------------------------------

  handle(ins, p1, p2, data, approved) {
    switch (ins) {
      case INS.GET_APP_NAME:
        return Buffer.from(APP_NAME);
      case INS.GET_VERSION:
        return [0, 1, 0];
      case INS.SET_SETTING:
        if (p1 === SETTING.BLIND_SIGNING && p2 <= 1) this.blindSigning = p2 === 1;
        else if (p1 === SETTING.AUTO_REVIEW && p2 <= AUTO_REVIEW.APPROVE_STATELESS) this.autoReview = p2;
        else throw fail(SW.WRONG_P1P2);
        return [];
      case INS.LIST_SIGNERS: {
        const pq = [0x00, 0x01, 0x02, 0x10, 0x11, 0x20, 0x30].map((c) => schemeByWire('pq', c));
        return [pq.length, ...pq.flatMap((s) => {
          const i = this.info(s, 'm');
          const sigMax = s.id === 'shrincs' ? SHRINCS.SL_SIG_SIZE : s.sizes.signature;
          return [s.wire.code, i[1] & ~FLAGS.EXHAUSTED, ...u16(s.sizes.publicKey), ...u16(sigMax)];
        }), 1, 0x00];
      }
      case INS.GET_PUBLIC_KEY: {
        if (p1 > 1) throw fail(SW.WRONG_P1P2);
        bySigner('classical', p2);
        const { path, rest } = readPath(data);
        if (rest.length) throw fail(SW.WRONG_LENGTH);
        const n = bip32Secp256k1(this.seed, path);
        const pk = getScheme('ecdsa-secp256k1').keygen(n.privateKey).publicKey;
        return [pk.length, ...pk, 32, ...n.chainCode];
      }
      case INS.PQ_KEYGEN: {
        if (p1 !== 0) throw fail(SW.WRONG_P1P2);
        const s = bySigner('pq', p2);
        const { path, rest } = readPath(data);
        return this.keygen(s, path, rest);
      }
      case INS.PQ_STEP: {
        if (p1 > 32) throw fail(SW.WRONG_P1P2);
        const s = bySigner('pq', p2);
        if (s.id !== 'hss' || !['building', 'renew'].includes(this.hss.phase)) throw fail(SW.STATE);
        const h = this.hss;
        h.steps++;
        if (h.steps < HSS_BUILD_STEPS) return [1, ...u16(h.steps), ...u16(HSS_BUILD_STEPS), 0, 0];
        h.phase = 'ready';
        this.output('pk', this.hssPublic());
        return [0, ...u16(HSS_BUILD_STEPS), ...u16(HSS_BUILD_STEPS), ...u16(52)];
      }
      case INS.PQ_GET_INFO: {
        if (p1 !== 0) throw fail(SW.WRONG_P1P2);
        const s = bySigner('pq', p2);
        return this.info(s, readPath(data).path);
      }
      case INS.GET_PK_CHUNK:
      case INS.GET_SIG_CHUNK: {
        const kind = ins === INS.GET_PK_CHUNK ? 'pk' : 'sig';
        if (!this.out || this.out.kind !== kind) throw fail(SW.STATE);
        const off = p1 * CHUNK;
        if (p2 === 0 || off + p2 > this.out.buf.length) throw fail(SW.WRONG_LENGTH);
        return this.out.buf.subarray(off, off + p2);
      }
      case INS.ECDSA_SIGN_HASH:
      case INS.PQ_SIGN_HASH:
      case INS.HYBRID_SIGN_HASH: {
        let ec = null, pq = null;
        if (ins === INS.ECDSA_SIGN_HASH) {
          if (p1 !== 0) throw fail(SW.WRONG_P1P2);
          ec = bySigner('classical', p2);
        } else if (ins === INS.PQ_SIGN_HASH) {
          if (p1 !== 0) throw fail(SW.WRONG_P1P2);
          pq = bySigner('pq', p2);
        } else {
          ec = bySigner('classical', p1);
          pq = bySigner('pq', p2);
        }
        const { path, rest } = readPath(data);
        if (!(rest.length === 32 || (pq && rest.length === 33))) throw fail(SW.WRONG_LENGTH);
        const opts = rest.length === 33 ? rest[32] : 0;
        if (opts & ~SIGN_OPTS.SHRINCS_STATELESS) throw fail(SW.BAD_DATA);
        if (pq) this.checkCanSign(pq, path);
        if (!this.blindSigning) throw fail(SW.BLIND_SIGNING_DISABLED);
        return this.openReview({ kind: 'sign', ec, pq, path, hash: rest.slice(0, 32), opts });
      }
      case INS.RUN: {
        if (p1 || p2) throw fail(SW.WRONG_P1P2);
        if (!approved) throw fail(SW.STATE);
        if (approved.kind === 'keygen') return this.runKeygen(approved);
        const { ec, pq, path, hash, opts } = approved;
        let der = [], v = 0, pqSig = null;
        if (ec) {
          const r = ec.signRecoverable(ec.deriveKey(this.seed, path), hash);
          der = [...r.der];
          v = r.v;
        }
        if (pq) {
          pqSig = this.pqSign(pq, path, hash, opts);
          this.output('sig', pqSig);
        } else {
          this.out = null;
        }
        return [der.length, ...der, v, ...u16(pqSig ? pqSig.length : 0)];
      }
      default:
        throw fail(SW.INS_NOT_SUPPORTED);
    }
  }

  async close() {}
}
