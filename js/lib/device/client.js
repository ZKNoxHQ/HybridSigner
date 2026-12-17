// HybridSigner device client (hybrid-signer/doc/APDU.md): one method per flow,
// the signer picked by its registry id (lib/schemes.js).
import { packPath } from '../derive.js';
import { getScheme } from '../schemes.js';
import { APP_NAME, AUTO_REVIEW, ApduError, CHUNK, CLA, INS, KEY_STATE, SETTING, SW, parse } from './protocol.js';


export class HybridSignerClient {
  /**
   * transport: { exchange(cla, ins, p1, p2, data) -> { data, sw } }
   * reviewer: async (approve, { choice }) => void, walks the on-device review (Speculos buttons, mock, person).
   * autoReview: test builds only. Before every APDU that opens a review, SET_SETTING tells the
   * device the answer (approve / reject / approve and "Stateless only"), so the review is
   * answered at once and nothing is drawn: no reviewer is needed.
   */
  /**
   * errorMs: how long an APDU that may open a review has to answer with an error first
   * (errors come back at once; a review keeps the APDU pending). keygenMs: same for
   * PQ_KEYGEN, which may also compute for a while before answering without a review.
   * The mock device answers synchronously, so 0 works there.
   */
  constructor(transport, { reviewer = null, autoReview = false, errorMs = 300, keygenMs = 2500 } = {}) {
    this.t = transport;
    this.reviewer = reviewer;
    this.autoReview = autoReview;
    this.errorMs = errorMs;
    this.keygenMs = keygenMs;
  }

  #first(pending, ms) {
    return Promise.race([pending, new Promise((r) => setTimeout(() => r(null), ms))]);
  }

  raw(ins, p1 = 0, p2 = 0, data = new Uint8Array(0)) {
    return this.t.exchange(CLA, ins, p1, p2, data);
  }

  async send(ins, p1 = 0, p2 = 0, data) {
    const r = await this.raw(ins, p1, p2, data);
    if (r.sw !== SW.OK) throw new ApduError(ins, r.sw);
    return r.data;
  }

  /** autoReview: tell the device how to answer the review the next APDU opens. */
  async #preset(approve, { choice = 'stateful' } = {}) {
    if (!this.autoReview) return;
    await this.setAutoReview(!approve ? AUTO_REVIEW.REJECT : choice === 'stateless' ? AUTO_REVIEW.APPROVE_STATELESS : AUTO_REVIEW.APPROVE);
  }

  /** An APDU that opens a review: the reviewer acts while it is pending. */
  async sendReviewed(ins, p1, p2, data, approve) {
    await this.#preset(approve);
    const pending = this.raw(ins, p1, p2, data);
    // errors (B00A, 6A88, ...) come back before any review opens
    const early = this.autoReview ? await pending : await this.#first(pending, this.errorMs);
    if (!early && this.reviewer) await this.reviewer(approve);
    const r = early ?? (await pending);
    if (r.sw !== SW.OK) throw new ApduError(ins, r.sw);
    return r.data;
  }

  /**
   * An APDU that may or may not open a review (keygen): if it has not answered
   * within a grace period, a review is on screen. Returns { data, reviewed }.
   */
  async sendMaybeReviewed(ins, p1, p2, data, approve, reviewOpts) {
    await this.#preset(approve, reviewOpts);
    const pending = this.raw(ins, p1, p2, data);
    if (this.autoReview) {
      // answered at once either way: an approved review answers 9000 with no data,
      // a keygen that needed none answers with its result
      const r = await pending;
      if (r.sw !== SW.OK) throw new ApduError(ins, r.sw);
      return { data: r.data, reviewed: r.data.length === 0 };
    }
    const first = await this.#first(pending, this.keygenMs);
    let r = first;
    let reviewed = false;
    if (!first) {
      reviewed = true;
      if (!this.reviewer) throw new Error('a review is open and no reviewer is set');
      await this.reviewer(approve, reviewOpts);
      r = await pending;
    }
    if (r.sw !== SW.OK) throw new ApduError(ins, r.sw);
    return { data: r.data, reviewed };
  }

  async getAppName() {
    return Buffer.from(await this.send(INS.GET_APP_NAME)).toString('ascii');
  }

  async isHybridSigner() {
    return (await this.getAppName()) === APP_NAME;
  }

  async getVersion() {
    const d = await this.send(INS.GET_VERSION);
    return `${d[0]}.${d[1]}.${d[2]}`;
  }

  async listSigners() {
    return parse.signers(await this.send(INS.LIST_SIGNERS));
  }

  async fetchChunks(ins, total) {
    const parts = [];
    for (let i = 0, off = 0; off < total; i++, off += CHUNK) {
      const len = Math.min(CHUNK, total - off);
      const d = await this.send(ins, i, len);
      if (d.length !== len) throw new Error(`chunk ${i}: ${d.length} bytes, expected ${len}`);
      parts.push(d);
    }
    return new Uint8Array(Buffer.concat(parts));
  }

  async getEcdsaPublicKey(path, classicalId = 'ecdsa-secp256k1') {
    return parse.publicKey(await this.send(INS.GET_PUBLIC_KEY, 0, getScheme(classicalId).wire.code, packPath(path)));
  }

  async pqInfo(schemeId, path) {
    return parse.info(await this.send(INS.PQ_GET_INFO, 0, getScheme(schemeId).wire.code, packPath(path)));
  }

  /** PQ_STEP until the key is built; returns the last step. */
  async build(schemeId, { budget = 8, onStep } = {}) {
    const code = getScheme(schemeId).wire.code;
    for (;;) {
      const st = parse.step(await this.send(INS.PQ_STEP, budget, code));
      onStep?.(st);
      if (st.ready) return st;
    }
  }

  /**
   * PQ_KEYGEN, the review and RUN when the device asks for one, PQ_STEP while
   * the key is building, then the public key. params: SHRINCS shape || depth ||
   * start, HSS 00 / A5 / 01 || seed32 (test builds). choice (SHRINCS stateful slot, asked
   * on the device after "Create key?"): 'stateful' keeps start, 'stateless' makes a
   * stateless-only slot.
   */
  async pqKeygen(schemeId, path, { params = new Uint8Array(0), approve = true, choice = 'stateful', onStep, budget } = {}) {
    const s = getScheme(schemeId);
    const data = Uint8Array.from([...packPath(path), ...params]);
    const { data: d, reviewed } = await this.sendMaybeReviewed(INS.PQ_KEYGEN, 0, s.wire.code, data, approve, { choice });
    let k = parse.keygen(reviewed ? await this.send(INS.RUN) : d);
    if (!k.ready) k = { ...(await this.build(schemeId, { budget, onStep })) };
    return this.fetchChunks(INS.GET_PK_CHUNK, k.pkLen);
  }

  /** HSS renews its bottom tree every 32 signatures: build it before the next one. */
  async prepare(schemeId, path) {
    const s = getScheme(schemeId);
    if (!s.stateful) return;
    const info = await this.pqInfo(schemeId, path);
    if (info.keyState === KEY_STATE.BUILDING) await this.build(schemeId);
  }

  async #signFlow(ins, p1, p2, path, hash, { approve = true, opts } = {}) {
    if (hash.length !== 32) throw new Error('hash must be 32 bytes');
    const data = Uint8Array.from([...packPath(path), ...hash, ...(opts === undefined ? [] : [opts])]);
    await this.sendReviewed(ins, p1, p2, data, approve);
    const run = parse.run(await this.send(INS.RUN));
    const signature = run.pqLen ? await this.fetchChunks(INS.GET_SIG_CHUNK, run.pqLen) : null;
    return { classical: run.der.length ? { der: run.der, v: run.v } : null, signature };
  }

  /** PQ signature of a 32-byte hash. opts bit 0: SHRINCS stateless. */
  async signHash(schemeId, path, hash, options = {}) {
    await this.prepare(schemeId, path);
    return this.#signFlow(INS.PQ_SIGN_HASH, 0, getScheme(schemeId).wire.code, path, hash, options);
  }

  async ecdsaSignHash(path, hash, { classicalId = 'ecdsa-secp256k1', ...options } = {}) {
    return this.#signFlow(INS.ECDSA_SIGN_HASH, 0, getScheme(classicalId).wire.code, path, hash, options);
  }

  /** ECDSA + PQ over the same hash, one review. */
  async signHybrid(classicalId, schemeId, path, hash, options = {}) {
    await this.prepare(schemeId, path);
    return this.#signFlow(INS.HYBRID_SIGN_HASH, getScheme(classicalId).wire.code, getScheme(schemeId).wire.code, path, hash, options);
  }

  /** Test builds only: SET_SETTING. */
  async setSetting(id, value) {
    await this.send(INS.SET_SETTING, id, value);
  }

  async setBlindSigning(on) {
    await this.setSetting(SETTING.BLIND_SIGNING, on ? 1 : 0);
  }

  /** Test builds only: AUTO_REVIEW.* (OFF shows the reviews again). */
  async setAutoReview(mode) {
    await this.setSetting(SETTING.AUTO_REVIEW, mode);
  }
}
