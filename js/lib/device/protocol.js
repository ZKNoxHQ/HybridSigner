// HybridSigner APDU protocol, as the host sees it: hybrid-signer/doc/APDU.md.
// Every byte layout the device tests depend on is in this file.
// All integers big-endian; a path is len (1) || len x u32.
export const CLA = 0xe0;

export const INS = {
  GET_VERSION: 0x03,
  GET_APP_NAME: 0x04,
  GET_PUBLIC_KEY: 0x05, // P1 0 silent / 1 show address, P2 EC id
  SET_SETTING: 0x0d, // test builds only: P1 setting (SETTING.*), P2 value
  PQ_KEYGEN: 0x11, // P2 PQ id, data path || params
  GET_SIG_CHUNK: 0x12, // P1 chunk index (x 255), P2 length
  GET_PK_CHUNK: 0x13,
  ECDSA_SIGN_HASH: 0x15, // P2 EC id
  HYBRID_SIGN_HASH: 0x16, // P1 EC id, P2 PQ id
  HYBRID_SIGN_USEROP: 0x17,
  PQ_SIGN_HASH: 0x18, // P2 PQ id
  PQ_STEP: 0x19, // P1 budget 0..32, P2 PQ id
  PQ_GET_INFO: 0x1a, // P2 PQ id, data path
  RUN: 0x1b,
  LIST_SIGNERS: 0x1c,
};

export const SW = {
  OK: 0x9000,
  REJECTED: 0x6985,
  STATE: 0x6986, // review pending, no approval for RUN, output not available, key building
  BAD_DATA: 0x6a80,
  NO_SHRINCS_SLOT: 0x6a84,
  WRONG_P1P2: 0x6a86,
  WRONG_LENGTH: 0x6a87,
  NO_KEY: 0x6a88,
  INS_NOT_SUPPORTED: 0x6d00,
  CLA_NOT_SUPPORTED: 0x6e00,
  BLIND_SIGNING_DISABLED: 0xb00a,
  EXHAUSTED: 0xb00b,
  SIGNER_UNAVAILABLE: 0xb00c,
  INTERNAL: 0x6600,
};

export const FLAGS = { STATEFUL: 0x01, NVM_KEY: 0x02, STATELESS_MODE: 0x04, EXHAUSTED: 0x08, DEVICE_KEY: 0x10 };
export const KEY_STATE = { NONE: 0, READY: 1, BUILDING: 2 };
export const SIGN_OPTS = { SHRINCS_STATELESS: 0x01 };
export const HSS_PARAMS = { KEEP: 0x00, TEST: 0x01, REPLACE: 0xa5 };
// SET_SETTING (test builds only): P1 = the setting, P2 = its value
export const SETTING = { BLIND_SIGNING: 0x00, AUTO_REVIEW: 0x01 };
// AUTO_REVIEW values: the reviews are answered at once, nothing is drawn (RAM, off when the app restarts)
export const AUTO_REVIEW = { OFF: 0x00, APPROVE: 0x01, REJECT: 0x02, APPROVE_STATELESS: 0x03 };
export const CHUNK = 255;
export const APP_NAME = 'HybridSigner';

const be16 = (b, o) => (b[o] << 8) | b[o + 1];
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

export const parse = {
  // PQ_KEYGEN (and RUN after a keygen review): status (0 ready, 1 building) || pk_len
  keygen: (b) => ({ ready: b[0] === 0, pkLen: be16(b, 1) }),
  // PQ_STEP: status (0 done) || done || total || pk_len
  step: (b) => ({ ready: b[0] === 0, done: be16(b, 1), total: be16(b, 3), pkLen: be16(b, 5) }),
  // PQ_GET_INFO (18 bytes)
  info: (b) => {
    if (b.length !== 18) throw new Error(`PQ_GET_INFO: ${b.length} bytes, expected 18`);
    return {
      keyState: b[0], flags: b[1], next: be32(b, 2), capacity: be32(b, 6),
      done: be16(b, 10), total: be16(b, 12), pkLen: be16(b, 14), sigMax: be16(b, 16),
    };
  },
  // RUN after a signing review: ec_len || DER || v || pq_len
  run: (b) => {
    const n = b[0];
    return { der: b.slice(1, 1 + n), v: b[1 + n], pqLen: be16(b, 2 + n) };
  },
  // LIST_SIGNERS: n || n x [id || flags || pk_len || sig_max] || n_ec || n_ec x id
  signers: (b) => {
    const n = b[0];
    const pq = [];
    for (let i = 0; i < n; i++) {
      const o = 1 + 6 * i;
      pq.push({ id: b[o], flags: b[o + 1], pkLen: be16(b, o + 2), sigMax: be16(b, o + 4) });
    }
    const m = b[1 + 6 * n];
    return { pq, ec: [...b.subarray(2 + 6 * n, 2 + 6 * n + m)] };
  },
  publicKey: (b) => ({ publicKey: b.slice(1, 1 + b[0]), chainCode: b.slice(2 + b[0], 2 + b[0] + b[1 + b[0]]) }),
};

export class ApduError extends Error {
  constructor(ins, sw) {
    super(`APDU 0x${ins.toString(16)} failed: SW 0x${sw.toString(16)}`);
    this.statusCode = sw;
  }
}
