// The scheme registry: one table drives the host signers, the derivation, the
// device client and the tests, so switching signers is one identifier.
//
// `wire` holds the HybridSigner APDU identifiers (CLA 0xE0): the PQ scheme
// rides in P2, the classical scheme in P1. Source: the HybridSigner build's
// protocol draft (doc/APDU.md of hybrid-signer); keep the two in step.
import { ecdsaSecp256k1 } from './signers/ecdsa.js';
import { mldsa44, mldsa65, mldsa87 } from './signers/mldsa.js';
import { falcon512, falcon1024 } from './signers/falcon.js';
import { hss } from './signers/hss.js';
import { shrincs } from './signers/shrincs.js';

const REGISTRY = new Map();

const REQUIRED = ['id', 'name', 'family', 'stateful', 'deriveKey', 'sign', 'verify'];

/** Adds a scheme (a future ECC curve, say). Ids and wire codes must be unique per role. */
export function registerScheme(scheme, wire) {
  for (const k of REQUIRED) if (!(k in scheme)) throw new Error(`scheme ${scheme.id ?? '?'} lacks ${k}`);
  if (REGISTRY.has(scheme.id)) throw new Error(`scheme already registered: ${scheme.id}`);
  if (!wire || !['classical', 'pq'].includes(wire.role) || !Number.isInteger(wire.code) || wire.code < 0 || wire.code > 0xff) {
    throw new Error(`scheme ${scheme.id}: wire must be { role: 'classical' | 'pq', code: 0..255 }`);
  }
  for (const s of REGISTRY.values()) {
    if (s.wire.role === wire.role && s.wire.code === wire.code) throw new Error(`wire code 0x${wire.code.toString(16)} already used by ${s.id}`);
  }
  const entry = Object.freeze({ ...scheme, wire: Object.freeze({ ...wire }) });
  REGISTRY.set(scheme.id, entry);
  return entry;
}

export function unregisterScheme(id) {
  return REGISTRY.delete(id);
}

export function getScheme(id) {
  const s = REGISTRY.get(id);
  if (!s) throw new Error(`unknown scheme: ${id} (known: ${[...REGISTRY.keys()].join(', ')})`);
  return s;
}

export function schemeByWire(role, code) {
  for (const s of REGISTRY.values()) if (s.wire.role === role && s.wire.code === code) return s;
  throw new Error(`no ${role} scheme with wire code 0x${code.toString(16)}`);
}

export const listSchemes = (filter = {}) =>
  [...REGISTRY.values()].filter((s) => Object.entries(filter).every(([k, v]) => (k === 'role' ? s.wire.role === v : s[k] === v)));

// P1 = classical, P2 = post-quantum
registerScheme(ecdsaSecp256k1, { role: 'classical', code: 0x00 });
registerScheme(mldsa44, { role: 'pq', code: 0x00 });
registerScheme(mldsa65, { role: 'pq', code: 0x01 });
registerScheme(mldsa87, { role: 'pq', code: 0x02 });
registerScheme(falcon512, { role: 'pq', code: 0x10 });
registerScheme(falcon1024, { role: 'pq', code: 0x11 });
registerScheme(hss, { role: 'pq', code: 0x20 });
registerScheme(shrincs, { role: 'pq', code: 0x30 });

export const BUILTIN_SCHEMES = Object.freeze([
  'ecdsa-secp256k1', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'falcon-512', 'falcon-1024', 'hss', 'shrincs',
]);
